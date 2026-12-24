"""RFID運転プロセスの残存検出。

このモジュールは読み取り専用であり、
プロセス停止やRFID機器への通信を行わない。
"""

from dataclasses import dataclass
from pathlib import Path
import os


# 評価環境と製品環境の両方を検出するため、
# 配置先ではなく実行対象ファイル名を照合する。
TARGET_NAMES = frozenset({
    b"rfid_launcher.py",
    b"rfid_logger_continuous.py",
    b"rfid_logger_recording.py",
    b"rfid_logger_usb.py",
    b"rfid_logger.py",
    b"rfid_service.py",
})

TARGET_MODULES = frozenset({
    name[:-3] for name in TARGET_NAMES
})


@dataclass(frozen=True)
class ScanResult:
    """検出結果と確認不能なプロセスを保持する。"""

    matches: tuple[int, ...]
    uncertain: tuple[int, ...]

    @property
    def blocked(self) -> bool:
        """残存または確認不能の場合は新規運転を禁止する。"""
        return bool(self.matches or self.uncertain)


def is_logger_command(raw: bytes) -> bool:
    """NUL区切りのプロセス引数を照合する。"""

    args = raw.split(b"\x00")

    for index, arg in enumerate(args):
        name = arg.rsplit(b"/", 1)[-1]

        if name in TARGET_NAMES:
            return True

        # python -m による起動にも対応する。
        if (
            arg == b"-m"
            and index + 1 < len(args)
            and args[index + 1] in TARGET_MODULES
        ):
            return True

    return False


def scan_processes(
    proc_root="/proc",
    *,
    owner_uid=None,
    exclude_pid=None,
) -> ScanResult:
    """同一ユーザーの運転プロセスを確認する。

    確認途中で終了したプロセスは無視する。
    確認不能な状態では安全側に倒す。
    """

    if owner_uid is None:
        owner_uid = os.getuid()

    if exclude_pid is None:
        exclude_pid = os.getpid()

    matches = []
    uncertain = []

    root = Path(proc_root)

    # /proc自体が確認不能な場合は例外を返し、
    # 呼び出し側で運転を禁止する。
    entries = list(root.iterdir())

    for entry in entries:
        if not entry.name.isascii():
            continue

        if not entry.name.isdecimal():
            continue

        pid = int(entry.name)

        if pid <= 0 or pid == exclude_pid:
            continue

        try:
            if entry.stat().st_uid != owner_uid:
                continue

            raw = (entry / "cmdline").read_bytes()

            # ゾンビやカーネルスレッド等は引数が空になる。
            if not raw:
                continue

            if is_logger_command(raw):
                matches.append(pid)

        except (FileNotFoundError, ProcessLookupError):
            continue

        except OSError:
            uncertain.append(pid)

    return ScanResult(
        matches=tuple(sorted(matches)),
        uncertain=tuple(sorted(uncertain)),
    )