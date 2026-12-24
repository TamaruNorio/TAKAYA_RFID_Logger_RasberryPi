"""TR3XM USB・LAN対応連続Inventoryロガー。

評価済みの通信処理、安全ガード、消音処理を再利用する。
EEPROM・FLASHへの書き込みは行わない。
"""

import argparse
import math
import signal
import socket
import sys
import time
import uuid

from datetime import datetime
from pathlib import Path

from continuous_inventory import (
    State,
    ProtocolError,
    build_frame,
    validate_frame,
    parse_mode_response,
)

from continuous_recorder import ContinuousRecorder
from rfid_disk_space import require_space
from rfid_safety_state import operation, endpoint_usb, endpoint_lan
from rfid_safe_usb_transport import SafeUSBTransport, verify_helper, legacy_clear
from rfid_safe_lan_transport import SafeLANTransport


# 通信条件は実機評価済みの値を維持する。
USB_ROM = b"1053MLT00"
LAN_ROM = b"1050MLT00"

PROGRESS_INTERVAL = 5.0
LOG_STREAM = None


class TcpPort:
    """LAN通信をUSB通信と同じインターフェースで扱う。"""

    def __init__(self, host, port, local_ip=None):
        self.host = host
        self.port = port
        self.local_ip = local_ip
        self.sock = None

    def __enter__(self):
        self.open()
        return self

    @property
    def is_open(self):
        return self.sock is not None and self.sock.fileno() >= 0

    def open(self):
        source = (
            (self.local_ip, 0)
            if self.local_ip else None
        )

        self.sock = socket.create_connection(
            (self.host, self.port),
            timeout=3.0,
            source_address=source,
        )

        try:
            self.sock.settimeout(0.05)
        except BaseException:
            self.sock.close()
            raise

    def __exit__(self, exc_type, exc, tb):
        self.close()

    def close(self):
        if self.sock is not None:
            self.sock.close()

    def fileno(self):
        return self.sock.fileno()

    @property
    def in_waiting(self):
        # 受信データを消費せず残存状態を確認する。
        previous = self.sock.gettimeout()

        try:
            self.sock.setblocking(False)

            try:
                data = self.sock.recv(
                    4096, socket.MSG_PEEK
                )
            except BlockingIOError:
                return 0

            if not data:
                raise ConnectionError("LAN接続切断")

            return len(data)

        finally:
            self.sock.settimeout(previous)

    def read(self, size):
        try:
            data = self.sock.recv(size)
        except socket.timeout:
            return b""

        if not data:
            raise ConnectionError("LAN接続切断")

        return data

    def write(self, data):
        previous = self.sock.gettimeout()

        try:
            self.sock.settimeout(0.5)
            self.sock.sendall(data)
            return len(data)

        finally:
            self.sock.settimeout(previous)


ACK_TIMEOUT = 3.0
QUIET_TIME = 0.3
DRAIN_TIMEOUT = 3.0


def log(message):
    """端末表示と通信ログを同時に保存する。"""

    timestamp = datetime.now().astimezone().isoformat(
        timespec="milliseconds"
    )

    text = f"{timestamp} {message}"

    if LOG_STREAM is not None:
        LOG_STREAM.write(text + "\n")
        LOG_STREAM.flush()

    print(text, flush=True)


def now_ms():
    return int(time.monotonic() * 1000)


def write_command(port, frame):
    """短い送信を正常終了として扱わない。"""

    written = port.write(frame)

    if written != len(frame):
        raise ProtocolError(
            f"送信長異常: {written}/{len(frame)}"
        )

    log("送信: " + frame.hex(" ").upper())


def read_frames(port, parser):
    """評価済み共通パーサーで受信データを解析する。"""

    data = port.read(1)
    result = parser.append(data, now_ms())

    if result.diagnostics:
        raise ProtocolError(
            "; ".join(result.diagnostics)
        )

    return result.frames


def read_setting(port, parser, subcommand, length):
    """設定読み取り専用。設定変更は行わない。"""

    if isinstance(port, SafeUSBTransport):
        port.before_setting(parser)
    if port.in_waiting or parser.buffered_bytes:
        raise ProtocolError("設定読み取り前に残存データあり")

    write_command(
        port,
        build_frame(0x4F, bytes([subcommand]))
    )

    deadline = time.monotonic() + ACK_TIMEOUT

    while time.monotonic() < deadline:
        for frame in read_frames(port, parser):
            cmd, data = validate_frame(frame)

            if (
                cmd != 0x30
                or len(data) != length
                or data[0] != subcommand
            ):
                raise ProtocolError("設定読み取り応答異常")

            log("受信: " + frame.hex(" ").upper())
            if isinstance(port, SafeUSBTransport):
                port.after_setting(parser, subcommand, length, frame)
            return frame, data

    raise ProtocolError("設定読み取りタイムアウト")


def guard(port, inventory, expected_rom):
    """既存の5項目の開始前ガードを維持する。"""

    parser = inventory.parser

    _, rom = read_setting(port, parser, 0x90, 10)

    if rom[1:] != expected_rom:
        raise ProtocolError("対象ROM不一致")

    frame, data = read_setting(port, parser, 0x00, 9)
    settings = parse_mode_response(frame)

    if settings.mode != 0:
        raise ProtocolError("コマンドモードではない")

    if settings.flags & 0xCC != 0x0C:
        raise ProtocolError("動作設定ガード不一致")

    _, data = read_setting(port, parser, 0x09, 2)

    if data[1] & 0x0E != 0x04:
        raise ProtocolError("通信設定ガード不一致")

    _, data = read_setting(port, parser, 0x76, 2)

    if data[1] != 0:
        raise ProtocolError("設定76ガード不一致")

    _, data = read_setting(port, parser, 0x79, 2)

    if data[1] != 0:
        raise ProtocolError("設定79ガード不一致")

    log("開始前安全ガード: 5/5 PASS")
    log(f"開始前設定: 0x{settings.flags:02X}")

    return settings


def feed_port(port, recorder):
    """受信・解析・記録を統合する。"""

    data = port.read(1)

    return recorder.feed(
        data,
        time.monotonic()
    )


def wait_state(port, recorder, expected):
    deadline = time.monotonic() + ACK_TIMEOUT

    while time.monotonic() < deadline:
        feed_port(port, recorder)

        if recorder.inventory.state == expected:
            return

    raise ProtocolError(
        f"状態移行タイムアウト: {expected.value}"
    )


def drain(port, recorder):
    """停止ACK後の残存UIDを処理する。"""

    deadline = time.monotonic() + DRAIN_TIMEOUT
    last_received = time.monotonic()

    while time.monotonic() < deadline:
        data = port.read(1)
        current = time.monotonic()

        recorder.feed(data, current)

        if data:
            last_received = current

        if (
            current - last_received >= QUIET_TIME
            and not port.in_waiting
            and not recorder.inventory.parser.buffered_bytes
        ):
            log("停止後残存データ: なし")
            return

    raise ProtocolError("停止後残存データ処理異常")




def open_transport(args, safety=None, scanner=None):
    """通常運転本体から安全トランスポートを利用する。"""
    if args.connection == "usb":
        if safety is None:
            raise ProtocolError("共通安全セッションなし")
        return SafeUSBTransport(safety, scanner=scanner), USB_ROM

    if safety is None or args.connection != "lan":
        raise ProtocolError("共通安全セッションなし")
    return SafeLANTransport(safety, TcpPort, scanner=scanner), LAN_ROM


def safe_log(message):
    """ログ異常時も設定復帰処理を妨げない。"""

    try:
        log(message)
    except Exception:
        try:
            print(message, file=sys.stderr, flush=True)
        except Exception:
            pass


def restore(port, recorder):
    """開始前設定への復帰を実行して確認する。"""

    inventory = recorder.inventory

    if not inventory.restore_required:
        return True

    # 停止送信より前にログ出力を行わない。
    stop = inventory.prepare_stop()

    written = port.write(stop)

    if written != len(stop):
        raise ProtocolError("復帰送信長異常")

    safe_log("復帰送信: " + stop.hex(" ").upper())

    wait_state(port, recorder, State.DRAINING)

    safe_log("停止ACK: PASS")

    drain(port, recorder)

    frame, _ = read_setting(
        port,
        inventory.parser,
        0x00,
        9,
    )

    inventory.confirm_restored(frame)

    safe_log("開始前設定への復帰: PASS")

    return not inventory.restore_required


def run(args, folder, *, scanner=None):
    """共通排他と永続状態を確認してから機器に接続する。"""
    # 既存CLIの無期限運転とGUIの時間制約を維持。
    # 共通ロックを取る前に実行条件の不足を検出する。
    import os
    if os.geteuid() == 0:
        raise ProtocolError("rootからの運転禁止")
    if scanner is None:
        verify_helper()
    legacy_clear()
    require_space(folder)
    endpoint = (
        endpoint_usb(args.port) if args.connection == "usb"
        else endpoint_lan(args.host, args.tcp_port, args.local_ip)
    )
    with operation(endpoint, "continuous") as safety:
        result = _run(args, folder, safety, scanner=scanner)
        if result == 0:
            safety.finish(restored=True)
        return result


def _run(args, folder, safety, *, scanner=None):
    """同一セッションの連続読み取り・終了時復帰を実行する。"""

    global LOG_STREAM

    operation_ok = False
    restored = False
    started_ok = False
    start_attempted = False

    with (
        (folder / "communication.log").open(
            "x", encoding="utf-8"
        ) as logfile,
        (folder / "events.csv").open(
            "x", encoding="utf-8-sig", newline=""
        ) as csvfile,
        (folder / "tag_counts.csv").open("x", encoding="ascii", newline="\n") as tagfile
    ):
        LOG_STREAM = logfile

        try:
            recorder = ContinuousRecorder(
                csvfile,
                mode=args.mode,
                cooldown=args.cooldown,
                tag_stream=tagfile,
            )

            inventory = recorder.inventory

            log(f"接続方式: {args.connection}")
            log(f"記録方式: {args.mode}")
            log(f"重複抑制時間: {args.cooldown}秒")
            log(f"保存先: {folder}")

            transport, expected_rom = open_transport(args, safety, scanner)

            with transport as port:
                try:
                    # 実FDとOS属性を照合後に初めて既存ガードの送信を許可する。
                    safety.verify_transport(port)
                    settings = guard(
                        port, inventory, expected_rom
                    )

                    # 永続保存の失敗では復帰義務を生成しない。
                    safety.prepare(settings.flags)
                    start = inventory.prepare_start(
                        settings
                    )

                    if start[7] != settings.flags & 0xEF:
                        raise ProtocolError("消音設定異常")

                    # 部分送信・ACK消失でも既存復帰を必ず試みる。
                    start_attempted = True
                    write_command(port, start)

                    wait_state(
                        port, recorder, State.RUNNING
                    )

                    safety.active()
                    started_ok = True

                    log("開始ACK: PASS")
                    log("連続読み取り開始")

                    started = time.monotonic()

                    deadline = (
                        started + args.duration
                        if args.duration is not None
                        else None
                    )

                    next_report = started + PROGRESS_INTERVAL
                    next_space_check = started

                    while True:
                        current = time.monotonic()

                        if (
                            deadline is not None
                            and current >= deadline
                        ):
                            operation_ok = True
                            break

                        if current >= next_space_check:
                            require_space(folder)
                            next_space_check = current + 1.0

                        feed_port(port, recorder)

                        current = time.monotonic()

                        if current >= next_report:
                            log(
                                f"運転進捗: "
                                f"{current-started:.0f}秒 / "
                                f"受信 {recorder.received}件 / "
                                f"記録 {recorder.recorded}件 / "
                                f"抑制 {recorder.suppressed}件"
                            )

                            next_report = (
                                current + PROGRESS_INTERVAL
                            )

                except KeyboardInterrupt:
                    operation_ok = started_ok

                    safe_log("利用者による停止要求")

                    inventory.mark_error()

                except Exception as exc:
                    inventory.mark_error()
                    safe_log(f"運転異常: {exc!r}")

                finally:
                    if start_attempted and inventory.restore_required:
                        try:
                            restored = restore(
                                port, recorder
                            )

                        except BaseException as exc:
                            restored = False

                            safe_log(
                                f"復帰確認失敗: {exc!r}"
                            )

                    else:
                        restored = True

                csvfile.flush()

                safe_log(
                    f"正常UID受信件数: {recorder.received}"
                )
                safe_log(
                    f"CSV記録件数: {recorder.recorded}"
                )
                safe_log(
                    f"重複抑制件数: {recorder.suppressed}"
                )
                safe_log(
                    f"開始前UID件数: {recorder.early}"
                )
                safe_log(
                    f"停止中UID件数: {recorder.late}"
                )

                if recorder.received != (
                    recorder.recorded + recorder.suppressed
                ):
                    operation_ok = False

                if not restored:
                    safe_log(
                        "警告: 機器設定の復帰を確認できません"
                    )

                if operation_ok and restored:
                    log("正常終了")
                    return 0

                safe_log("異常終了")
                return 1

        finally:
            LOG_STREAM = None


def interrupted(signum, frame):
    raise KeyboardInterrupt(
        f"終了要求: {signum}"
    )


def parse_args(argv=None):
    """実機接続前に引数を検証する。"""

    parser = argparse.ArgumentParser(
        description="TR3XM連続Inventoryロガー"
    )

    parser.add_argument(
        "--connection",
        choices=("usb", "lan"),
        required=True,
        help="接続方式",
    )

    parser.add_argument("--port", help="USBポート")
    parser.add_argument("--host", help="LAN接続先")
    parser.add_argument(
        "--tcp-port", type=int, default=9004
    )
    parser.add_argument(
        "--local-ip", help="LAN送信元IP"
    )

    parser.add_argument(
        "--mode",
        choices=("all", "cooldown"),
        default="all",
    )

    parser.add_argument(
        "--cooldown", type=float, default=5.0
    )

    parser.add_argument(
        "--duration",
        type=float,
        help="運転秒数。省略時はCtrl+Cまで運転",
    )

    parser.add_argument(
        "--output-dir", default="data"
    )

    args = parser.parse_args(argv)

    if args.connection == "usb":
        if not args.port:
            parser.error("USBポート指定が必要")

    if args.connection == "lan":
        if not args.host:
            parser.error("LAN接続先指定が必要")

    if not 1 <= args.tcp_port <= 65535:
        parser.error("TCPポート番号異常")

    if (
        not math.isfinite(args.cooldown)
        or args.cooldown <= 0
    ):
        parser.error("重複抑制時間異常")

    if args.duration is not None:
        if (
            not math.isfinite(args.duration)
            or args.duration <= 0
        ):
            parser.error("運転時間異常")

    return args


def main(argv=None):
    args = parse_args(argv)

    signal.signal(signal.SIGTERM, interrupted)

    if hasattr(signal, "SIGHUP"):
        signal.signal(signal.SIGHUP, interrupted)

    try:
        base = Path(args.output_dir)

        base.mkdir(parents=True, exist_ok=True)

        timestamp = datetime.now().strftime(
            "%Y%m%d-%H%M%S"
        )

        folder = base / (
            f"run_{timestamp}_{uuid.uuid4().hex[:8]}"
        )

        folder.mkdir(exist_ok=False)

        return run(args, folder)

    except KeyboardInterrupt:
        print("接続開始前または終了処理中の中断")
        return 1

    except Exception as exc:
        print(
            f"異常終了: {exc!r}",
            file=sys.stderr,
            flush=True,
        )
        return 1


if __name__ == "__main__":
    sys.exit(main())
