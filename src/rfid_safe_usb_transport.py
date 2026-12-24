"""USB連続Inventoryの製品側安全トランスポート。

評価済みシリアル条件、入力破棄抑止、TIOCEXCL、OS占有照合と
許可コマンド列を本体の共通運転経路へ組み込む。個体値・UID・IPは固定しない。
"""
import inspect
import os
import re
import stat
import subprocess
import time
from pathlib import Path

import rfid_usb_identity as identity
import rfid_safety_provider as provider
from continuous_inventory import ModeSettings, MODE_COMMAND, build_mode_change
from continuous_recorder import SilentInventory
from rfid_operation_lock import SafetyError, safety_directory

# 実機評価済みpySerial 3.5 open実体。公開時は対応版を別途評価して追加する。
SERIAL_OPEN_SHA = 'e3f1be4f02c9300e2e405ae2582f8780c944762f9bcee503fffc0acf836ef5ac'
HELPER = Path('/usr/local/libexec/takaya-rfid-usb-scan')


def require(ok, message):
    if not ok:
        raise SafetyError(message)


def legacy_clear():
    """古い異常印は保持。現プロセスの正規サービス管理記録だけ許容。"""
    import rfid_process_guard as guard
    import rfid_service as service
    roots = {safety_directory().parent / 'TAKAYA_RFID_Logger/runtime',
             Path(__file__).resolve().parent.parent / 'runtime',
             Path(__file__).resolve().parent / 'runtime'}
    # サービスの明示状態ディレクトリはランチャーが設定する。
    if service.ACTIVE_STATE_DIR is not None:
        roots.add(service.ACTIVE_STATE_DIR)
    for directory in roots:
        require(not os.path.lexists(directory / 'process.pending'), '旧運転未完了印あり')
        if os.path.lexists(directory / 'process.json'):
            saved = service.read_state(directory)
            current = guard.read_identity(os.getpid())
            require(saved is not None and current is not None and saved[0] == current,
                    '別の旧運転状態あり')


def start_id():
    value = Path('/proc/self/stat').read_text().rpartition(')')[2].split()[19]
    require(value.isdecimal(), '自PID開始ID不正')
    return value


def exclusive_serial(path):
    """USBシリアル通信の排他オープン方式を共通化する。生成時はデバイスを開かない。"""
    import serial
    import fcntl
    import termios
    require(serial.VERSION == '3.5' and serial.Serial.__module__ == 'serial.serialposix',
            'pySerial実体不一致')
    require(identity.sha256(inspect.getsource(serial.Serial.open).encode()) == SERIAL_OPEN_SHA,
            '評価済みpySerial open実体不一致')

    class Port(serial.Serial):
        suppressed = 0

        def _reset_input_buffer(self):
            require(not self.is_open and self.suppressed == 0, '予期しない入力破棄要求')
            self.suppressed += 1

        def open(self):
            require(self.suppressed == 0 and not self.is_open, '再オープン禁止')
            try:
                super().open()
                require(self.is_open and self.suppressed == 1, '入力破棄抑止未確認')
                fcntl.ioctl(self.fileno(), termios.TIOCEXCL)
            except BaseException:
                if self.is_open:
                    self.close()
                raise

    port = Port(port=None, baudrate=19200, bytesize=8, parity='N', stopbits=1,
                timeout=0.05, write_timeout=0.5, xonxoff=False,
                rtscts=False, dsrdtr=False, exclusive=True)
    port.port = path
    require(port.is_open is False, '生成時USBオープン禁止')
    return port


def verify_helper():
    """root所有の読取専用ヘルパー。未導入/権限異常は送信せず停止。

    アプリから任意Pythonソースをsudoに渡さない。管理者による導入が必要。
    """
    for directory in (HELPER.parent, *HELPER.parent.parents):
        st = directory.lstat()
        require(stat.S_ISDIR(st.st_mode) and st.st_uid == 0 and not st.st_mode & 0o022,
                '管理者ヘルパー配置権限異常')
    st = HELPER.lstat()
    require(stat.S_ISREG(st.st_mode) and st.st_uid == 0 and not st.st_mode & 0o022 and
            st.st_nlink == 1 and bool(st.st_mode & 0o111), '管理者ヘルパー実体権限異常')


def transient_scan_hold(result):
    """全阻害理由がFD消滅だけの場合に限り再照会候補とする。"""
    return (result.returncode == 1 and result.stderr == '' and
            re.fullmatch(r'ADMIN SCAN HOLD: 占有/確認不能: [1-9][0-9]*:確認途中FD消滅(?:, [1-9][0-9]*:確認途中FD消滅)*\n',
                         result.stdout) is not None)


def run_helper(arguments, node, fd):
    # 従来の4秒を共有する。RFIDコマンドの再送は行わない。
    deadline = time.monotonic() + 4
    command = ['/usr/bin/sudo', '-n', '--', str(HELPER), *arguments]
    for attempt in range(2):
        verify_helper()
        remaining = deadline - time.monotonic()
        require(remaining > 0, 'OS照会期限超過')
        result = subprocess.run(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, text=True, encoding='utf-8',
                                errors='strict', timeout=remaining, close_fds=True, check=False)
        if attempt == 0 and transient_scan_hold(result):
            print(f'OS照会再確認: {result.stdout[:4096]!r}', flush=True)
            continue
        return parse_scan(result, node, fd)


def scan_installed(path, node, fd):
    return run_helper([str(os.getpid()), start_id(), 'none' if fd is None else str(fd), path, *map(str, node)], node, fd)


def scan_lan_installed(endpoint, node, fd):
    return run_helper(['lan',str(os.getpid()),start_id(),'none' if fd is None else str(fd),
                       endpoint[1],str(endpoint[2])], node, fd)


def parse_scan(result, node, fd):
    """stderr、複数行、余分な文字列、FD/ノード不一致は全て停止する。"""
    # 判定条件は変更せず、失敗時の実際の応答を記録する。
    # reprで改行等をエスケープし、ログの行構造を維持する。
    if result.returncode != 0 or result.stderr != '':
        raise SafetyError(
            f'OS照会異常/標準エラーあり: exit={result.returncode} '
            f'stdout={result.stdout[:4096]!r} stderr={result.stderr[:4096]!r}'
        )
    match = re.fullmatch(r'ADMIN SCAN PASS: 可視PID=([1-9][0-9]{0,7}) own_fd=(none|0|[1-9][0-9]{0,8}) node=(0|[1-9][0-9]*):(0|[1-9][0-9]*):(0|[1-9][0-9]*)\n', result.stdout)
    require(match is not None, 'OS照会応答形式異常')
    actual_fd = None if match[2] == 'none' else int(match[2])
    actual_node = tuple(int(match[i]) for i in (3, 4, 5))
    require(actual_node == node and actual_fd == fd, 'OS照会応答FD/ノード不一致')
    return provider.ScanReceipt(actual_node, actual_fd, int(match[1]))


def frames_for(flags):
    """登録監査から取得した元設定を使う。タグIDや環境の固定値は参照しない。"""
    settings = ModeSettings(MODE_COMMAND, flags)
    # 既存のRAM開始・停止・消音ロジックのみを再利用する。
    start = SilentInventory().prepare_start(settings)
    stop = build_mode_change(settings, MODE_COMMAND)
    return tuple(bytes.fromhex(x[2]) for x in provider.SEQUENCE) + (
        start, stop, bytes.fromhex(provider.SEQUENCE[1][2]))


class SafeUSBTransport:
    """共通operation.lockを保持したSessionからのみ構成される運転ポート。"""
    def __init__(self, safety, scanner=None, factory=None):
        path, observation, binding, flags = safety.usb_parameters()
        self.path = path
        self.obs = observation
        self.binding = binding
        self.flags = flags
        self.expected_rom = b"1053MLT00"
        self.scanner = scan_installed if scanner is None else scanner
        self.factory = exclusive_serial if factory is None else factory
        self.safety = safety
        self.command = safety._record.kind == "command"
        self.frames = frames_for(flags)[:5] if self.command else frames_for(flags)
        self.inventory_frame = bytes.fromhex('02007803f0400103b10d')
        self.index = 0
        self.driver = None
        self.opened = False

    def _scan(self, fd):
        result = self.scanner(self.path, self.obs.node, fd)
        require(type(result) is provider.ScanReceipt and result.node == self.obs.node
                and result.own_fd == fd and type(result.visible_pids) is int
                and result.visible_pids > 0, 'OS占有照会不成立')
        print(f'ADMIN SCAN PASS: 可視PID={result.visible_pids} own_fd={fd}', flush=True)

    def __enter__(self):
        require(not self.opened, '再オープン禁止')
        self.opened = True
        require(os.geteuid() != 0, "rootからのUSB操作禁止")
        legacy_clear()
        require(identity.observe(self.path) == self.obs, 'USB個体変化')
        self._scan(None)
        self.driver = self.factory(self.path)
        try:
            require(not self.driver.is_open, '生成時USBオープン禁止')
            self.driver.open()
            identity.verify_open(self.path, self.driver, self.obs, self.binding)
            self._scan(self.fileno())
            return self
        except BaseException:
            if self.driver.is_open:
                self.driver.close()
            raise

    def __exit__(self, *_):
        self.driver.close()
        require(not self.driver.is_open, 'USBクローズ異常')
        self._scan(None)
        require(identity.observe(self.path) == self.obs, 'USBクローズ後の識別変化')

    @property
    def in_waiting(self):
        return self.driver.in_waiting

    def fileno(self):
        return self.driver.fileno()

    def read(self, count):
        require(type(count) is int and (count == 1 or self.command and 1 <= count <= 258), '許可外受信')
        return self.driver.read(count)

    def write(self, frame):
        allowed = (self.index < len(self.frames) and frame == self.frames[self.index])
        if self.command and self.index >= 5:
            allowed = self.safety._active and frame == self.inventory_frame
        require(self.driver.is_open and type(frame) is bytes and allowed,
                '許可外送信・順序・再送禁止')
        # 復帰送信前はOS再照会・ログ・ディスク書込みで復帰を遅らせない。
        if self.command or self.index != 6:
            self.verify_before_write()
        self.index += 1
        recovery = not self.command and self.index == 7

        def emit(message):
            try:
                print(message, flush=True)
            except Exception:
                pass

        if not recovery:
            emit('TX ATTEMPT ' + frame.hex())
        try:
            written = self.driver.write(frame)
        finally:
            if recovery:
                emit('TX ATTEMPT ' + frame.hex() + ' (復帰送信後記録)')
        if written == len(frame):
            emit('TX COMPLETE ' + frame.hex())
        return written

    def verify_before_write(self):
        legacy_clear()
        identity.verify_open(self.path, self.driver, self.obs, self.binding)

    @property
    def timeout(self):
        return self.driver.timeout

    @timeout.setter
    def timeout(self, value):
        self.driver.timeout = value

    def before_setting(self, parser):
        provider.quiet(self, parser, time.monotonic, time.sleep)

    def after_setting(self, parser, sub, length, frame):
        provider.verify_response(sub, length, frame, self.flags, self.expected_rom)
        provider.quiet(self, parser, time.monotonic, time.sleep)
