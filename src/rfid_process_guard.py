"""RFIDロガーのプロセス識別と安全停止を支援する。

このモジュールはRFID通信を行わない。
LinuxのPID再利用による誤停止を防止する。
"""

import os
import signal
import time

from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class ProcessIdentity:
    """PIDだけではなく起動時刻と起動引数も保持する。"""

    pid: int
    start_ticks: int
    command: tuple
    boot_id: str

    def __post_init__(self):
        if type(self.pid) is not int or self.pid <= 1:
            raise ValueError("PID異常")

        if (
            type(self.start_ticks) is not int
            or self.start_ticks < 0
        ):
            raise ValueError("プロセス開始時刻異常")

        if (
            not isinstance(self.command, tuple)
            or not self.command
            or not all(
                isinstance(value, str) and value
                for value in self.command
            )
        ):
            raise ValueError("起動引数異常")

        if not isinstance(self.boot_id, str) or not self.boot_id:
            raise ValueError("OS起動識別子異常")


def parse_proc_stat(text, expected_pid):
    """Linuxの/proc/PID/statから開始時刻を取得する。

    プロセス名には空白や括弧が含まれるため、
    単純な空白区切りでは解析しない。
    """

    opening = text.find("(")
    closing = text.rfind(")")

    if opening < 1 or closing <= opening:
        raise ValueError("プロセス情報形式異常")

    pid = int(text[:opening].strip())

    if pid != expected_pid:
        raise ValueError("PID不一致")

    fields = text[closing + 1:].split()

    if len(fields) < 20:
        raise ValueError("プロセス情報不足")

    state = fields[0]
    start_ticks = int(fields[19])

    if start_ticks < 0:
        raise ValueError("開始時刻異常")

    return state, start_ticks


def read_identity(pid, proc_root="/proc"):
    """対象プロセスの現在の識別情報を取得する。

    存在しないプロセス、終了済みプロセスはNoneを返す。
    権限異常や解析異常は隠蔽しない。
    """

    if type(pid) is not int or pid <= 1:
        raise ValueError("PID異常")

    root = Path(proc_root)
    directory = root / str(pid)

    try:
        boot_id = (
            root / "sys/kernel/random/boot_id"
        ).read_text(encoding="ascii").strip()

        first = (
            directory / "stat"
        ).read_text(encoding="utf-8")

        state, ticks = parse_proc_stat(first, pid)

        if state in ("Z", "X", "x"):
            return None

        raw = (directory / "cmdline").read_bytes()

        command = tuple(
            os.fsdecode(value)
            for value in raw.rstrip(b"\0").split(b"\0")
            if value
        )

        second = (
            directory / "stat"
        ).read_text(encoding="utf-8")

        state2, ticks2 = parse_proc_stat(second, pid)

        if state2 in ("Z", "X", "x"):
            return None

        if ticks != ticks2:
            raise RuntimeError("識別情報取得中にPID再利用を検出")

        return ProcessIdentity(
            pid, ticks, command, boot_id
        )

    except (FileNotFoundError, ProcessLookupError):
        return None


def classify(expected, actual):
    """保存済み識別情報と現在の情報を比較する。"""

    if actual is None:
        return "stopped"

    if expected != actual:
        return "mismatch"

    return "running"


def request_stop(
    expected,
    read=read_identity,
    open_pidfd=None,
    send_pidfd=None,
    close_fd=os.close,
):
    """一致したプロセスにだけSIGTERMを送信する。

    PID番号への直接killは行わない。
    Linuxのpidfdを使用し、PID再利用競合を回避する。
    pidfdが利用できない環境では安全側に停止する。
    """

    if open_pidfd is None:
        open_pidfd = getattr(os, "pidfd_open", None)

    if send_pidfd is None:
        send_pidfd = getattr(signal, "pidfd_send_signal", None)

    if open_pidfd is None or send_pidfd is None:
        raise RuntimeError("安全停止用pidfdが利用できない")

    if classify(expected, read(expected.pid)) != "running":
        return False

    try:
        fd = open_pidfd(expected.pid, 0)
    except ProcessLookupError:
        return False

    try:
        # pidfd取得後にも識別情報を再確認する。
        if classify(expected, read(expected.pid)) != "running":
            return False

        try:
            send_pidfd(fd, signal.SIGTERM, None, 0)
        except ProcessLookupError:
            return False

        return True

    finally:
        close_fd(fd)


def wait_stopped(
    expected,
    timeout=15.0,
    read=read_identity,
    clock=time.monotonic,
    sleep=time.sleep,
):
    """停止を期限付きで監視する。

    停止確認だけでは正常終了や設定復帰を意味しない。
    強制終了や自動再送は行わない。
    """

    if not 0 < timeout <= 60:
        raise ValueError("停止待機時間異常")

    deadline = clock() + timeout

    while True:
        state = classify(expected, read(expected.pid))

        if state != "running":
            return state

        remaining = deadline - clock()

        if remaining <= 0:
            return "timeout"

        sleep(min(0.1, remaining))
