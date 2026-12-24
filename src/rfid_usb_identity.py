"""USB経路の照合。機器ノードを開かず、OSの属性を検査する。

USBブリッジはRFID機器本体の個体識別を保証しない。
実際の機器個体確認は管理者の責任とする。
"""
import hashlib
import os
import re
import stat
from dataclasses import dataclass
from pathlib import Path

from rfid_operation_lock import SafetyError


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def digest(value):
    return type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value) is not None


@dataclass(frozen=True)
class Binding:
    vid: str
    pid: str
    serial_sha: str
    alias_sha: str
    physical_sha: str

    def validate(self):
        # 初回評価で観測したUSB種別だけを許可する。個々の識別子は登録値。
        if ((self.vid, self.pid) != ("0403", "6015")
                or not all(digest(x) for x in
                           (self.serial_sha, self.alias_sha, self.physical_sha))):
            raise SafetyError("USB登録情報不正")
        return self


@dataclass(frozen=True)
class Observation:
    vid: str
    pid: str
    serial_sha: str
    alias_sha: str
    node: tuple

    def matches(self, binding):
        binding.validate()
        return (self.vid, self.pid, self.serial_sha, self.alias_sha) == (
            binding.vid, binding.pid, binding.serial_sha, binding.alias_sha)


def read_attribute(path):
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode):
        raise SafetyError("USB属性ファイル種別異常")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        after = os.fstat(stream.fileno())
        if (not stat.S_ISREG(after.st_mode)
                or (after.st_dev, after.st_ino) != (info.st_dev, info.st_ino)):
            raise SafetyError("USB属性読み取り中に変化")
        raw = stream.read(4097)
    if len(raw) > 4096:
        raise SafetyError("USB属性サイズ異常")
    return raw.decode("utf-8", errors="strict").strip()


def node_id(info):
    if not stat.S_ISCHR(info.st_mode):
        raise SafetyError("USBノード種別異常")
    return (info.st_dev, info.st_ino, info.st_rdev)


def observe(port):
    """評価対象のttyUSBまたはby-id経路を調べる。シリアルを開かない。"""
    if type(port) is not str or not (
            re.fullmatch(r"/dev/ttyUSB[0-9]+", port)
            or re.fullmatch(r"/dev/serial/by-id/[^/]+", port)):
        raise SafetyError("USB接続先形式異常")
    path = Path(port)
    tty = path.resolve(strict=True)
    if not re.fullmatch(r"/dev/ttyUSB[0-9]+", str(tty)):
        raise SafetyError("USBノード解決先異常")
    before = node_id(tty.lstat())
    syslink = Path("/sys/dev/char") / f"{os.major(before[2])}:{os.minor(before[2])}"
    device = syslink.resolve(strict=True)
    devices = Path("/sys/devices").resolve(strict=True)
    if not device.is_relative_to(devices):
        raise SafetyError("USB sysfs経路異常")
    parent = next((p for p in (device, *device.parents)
                   if p.is_relative_to(devices)
                   and (p / "idVendor").is_file() and (p / "idProduct").is_file()), None)
    if parent is None:
        raise SafetyError("USB属性なし")
    vid = read_attribute(parent / "idVendor").lower()
    pid = read_attribute(parent / "idProduct").lower()
    serial = read_attribute(parent / "serial")
    if not serial:
        raise SafetyError("USBブリッジ識別子なし")
    aliases = []
    for alias in Path("/dev/serial/by-id").iterdir():
        try:
            if alias.is_symlink() and alias.resolve(strict=True) == tty:
                aliases.append(alias)
        except FileNotFoundError:
            continue
    if len(aliases) != 1:
        raise SafetyError("USB安定別名が一意でない")
    if str(path).startswith("/dev/serial/by-id/") and path != aliases[0]:
        raise SafetyError("USB別名不一致")
    if (node_id(tty.lstat()) != before or path.resolve(strict=True) != tty
            or syslink.resolve(strict=True) != device):
        raise SafetyError("USB接続情報が確認途中に変化")
    return Observation(vid, pid, sha256(serial.encode("utf-8")),
                       sha256(os.fsencode(aliases[0].name)), before)


def verify_open(port, transport, expected, binding):
    """ポートオープン後・最初の送信前にFDと再取得した属性を突合する。"""
    actual = node_id(os.fstat(transport.fileno()))
    again = observe(port)
    if actual != expected.node or again != expected or not again.matches(binding):
        raise SafetyError("USBオープン前後の識別情報不一致")
