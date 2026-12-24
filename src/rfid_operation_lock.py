"""同一Linuxユーザー内の全運転経路に共通する排他制御候補。

RFID通信は行わない。事前に管理者が用意した専用ディレクトリと
ロックファイルのみを利用する。ロックファイルを削除・置換しない。
"""
import os
import stat
import sys
from contextlib import contextmanager
from pathlib import Path


class SafetyError(RuntimeError):
    """運転許可条件を満たさない場合の例外。"""


def safety_directory():
    """実行アカウントの登録済みホームを基準とする固定パス。"""
    if sys.platform != "linux":
        raise SafetyError("安全管理はLinux専用です")
    import pwd
    return Path(pwd.getpwuid(os.geteuid()).pw_dir) / ".takaya_rfid_safety"


def check_regular(fd, directory_fd, name):
    """所有者・権限・ファイル種別・パスとFDの一致を確認する。"""
    current = os.fstat(fd)
    path = os.stat(name, dir_fd=directory_fd, follow_symlinks=False)
    if (not stat.S_ISREG(current.st_mode)
            or current.st_uid != os.geteuid()
            or stat.S_IMODE(current.st_mode) != 0o600
            or current.st_nlink != 1
            or (current.st_dev, current.st_ino) != (path.st_dev, path.st_ino)):
        raise SafetyError("安全管理ファイル不正: " + name)


@contextmanager
def operation_lock():
    """運転主体だけが保持する排他ロック。非待機で失敗させる。"""
    if sys.platform != "linux":
        raise SafetyError("安全管理はLinux専用です")
    import fcntl
    directory = safety_directory()
    directory_fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(directory_fd)
        if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
            raise SafetyError("安全管理ディレクトリの権限異常")
        lock_fd = os.open(
            "operation.lock", os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK,
            dir_fd=directory_fd,
        )
        try:
            check_regular(lock_fd, directory_fd, "operation.lock")
            try:
                fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as exc:
                raise SafetyError("別のRFID運転が実行中です") from exc
            check_regular(lock_fd, directory_fd, "operation.lock")
            yield directory_fd
        finally:
            os.close(lock_fd)
    finally:
        os.close(directory_fd)
