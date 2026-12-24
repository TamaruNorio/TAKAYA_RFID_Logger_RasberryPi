"""RFIDロガーの起動・状態確認・安全停止を管理する。

RFID通信そのものは既存ランチャーに委譲する。
管理処理はLinux環境を対象とする。
"""

import argparse
import json
import os
import subprocess
import sys
import time

from contextlib import contextmanager
from dataclasses import asdict
from pathlib import Path

import rfid_process_guard as guard


SRC = Path(__file__).resolve().parent
ROOT = SRC.parent
DEFAULT_STATE_DIR = ROOT / "runtime"
ACTIVE_STATE_DIR = None  # ランチャーの子プロセスにだけ設定
START_TIMEOUT = 3.0
STOP_TIMEOUT = 15.0


def identity_to_dict(identity):
    """プロセス識別情報をJSON保存可能な形式にする。"""

    result = asdict(identity)
    result["command"] = list(identity.command)
    return result


def identity_from_dict(data):
    """保存済み識別情報を厳密に復元する。"""

    if not isinstance(data, dict):
        raise ValueError("識別情報形式異常")

    required = {
        "pid",
        "start_ticks",
        "command",
        "boot_id",
    }

    if set(data) != required:
        raise ValueError("識別情報項目異常")

    if not isinstance(data["command"], list):
        raise ValueError("起動引数形式異常")

    return guard.ProcessIdentity(
        pid=data["pid"],
        start_ticks=data["start_ticks"],
        command=tuple(data["command"]),
        boot_id=data["boot_id"],
    )


def build_command(config, state_dir=None):
    """既存ランチャーを起動する引数を生成する。"""

    config = Path(config).resolve(strict=True)

    if not config.is_file():
        raise ValueError("設定ファイル異常")

    command = [
        sys.executable,
        "-X", "utf8",
        "-B", "-u",
        str(SRC / "rfid_launcher.py"),
        "--config",
        str(config),
    ]
    if state_dir is not None:
        command += ["--service-state-dir", str(Path(state_dir).resolve())]
    return command


def read_state(directory):
    """管理情報を読み取る。破損時は停止操作を拒否する。"""

    path = Path(directory) / "process.json"

    if not path.exists():
        return None

    if path.stat().st_size > 65536:
        raise ValueError("管理情報サイズ異常")

    data = json.loads(
        path.read_text(encoding="utf-8")
    )

    if not isinstance(data, dict):
        raise ValueError("管理情報形式異常")

    if set(data) != {"version", "identity", "phase"}:
        raise ValueError("管理情報項目異常")

    if type(data["version"]) is not int or data["version"] != 1:
        raise ValueError("管理情報バージョン異常")

    if data["phase"] not in ("starting", "running", "stopping"):
        raise ValueError("管理状態異常")

    return identity_from_dict(data["identity"]), data["phase"]


def write_state(directory, identity, phase):
    """管理情報を一時ファイル経由で置き換える。"""

    if phase not in ("starting", "running", "stopping"):
        raise ValueError("管理状態異常")

    directory = Path(directory)

    data = {
        "version": 1,
        "identity": identity_to_dict(identity),
        "phase": phase,
    }

    path = directory / "process.json"
    pending = directory / "process.pending"

    fd = os.open(
        pending,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL,
        0o600,
    )

    with os.fdopen(fd, "w", encoding="utf-8") as stream:
        json.dump(data, stream, ensure_ascii=False)
        stream.write("\n")
        stream.flush()
        os.fsync(stream.fileno())

    os.replace(pending, path)


@contextmanager
def operation_lock(directory):
    """複数の管理操作が同時に実行されることを防ぐ。"""

    if sys.platform != "linux":
        raise RuntimeError("管理操作はLinux専用です")

    import fcntl

    directory = Path(directory)
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)

    with (directory / "operation.lock").open("a") as stream:
        try:
            fcntl.flock(
                stream.fileno(),
                fcntl.LOCK_EX | fcntl.LOCK_NB,
            )
        except BlockingIOError:
            raise RuntimeError("別の管理操作が実行中です")

        try:
            yield
        finally:
            fcntl.flock(stream.fileno(), fcntl.LOCK_UN)


def current_status(directory, read=guard.read_identity):
    """保存済み情報と現在のプロセスを照合する。"""

    state = read_state(directory)

    if state is None:
        return "unregistered"

    identity, phase = state

    status = guard.classify(
        identity,
        read(identity.pid),
    )

    if status == "running":
        return phase

    return status


def stop_service(
    directory,
    read=guard.read_identity,
    request=guard.request_stop,
    wait=guard.wait_stopped,
):
    """一致する管理対象だけに停止要求を送る。"""

    state = read_state(directory)

    if state is None:
        return "unregistered"

    identity, phase = state

    status = guard.classify(
        identity,
        read(identity.pid),
    )

    if status != "running":
        return status

    write_state(directory, identity, "stopping")

    if not request(identity):
        return "request_rejected"

    # 停止済みという結果だけでは正常終了を保証しない。
    return wait(identity, timeout=STOP_TIMEOUT)


def start_service(directory, config):
    """既存ランチャーを独立したプロセスとして起動する。"""

    directory = Path(directory)

    # 異常終了後の管理情報も勝手に消さない。
    if read_state(directory) is not None:
        raise RuntimeError(
            "既存管理情報があります。自動再起動は禁止です"
        )

    if (directory / "process.pending").exists():
        raise RuntimeError("未完了の管理情報があります")

    command = build_command(config, directory)

    # pidfdを利用できない環境では起動しない。
    import signal

    if not callable(getattr(os, "pidfd_open", None)):
        raise RuntimeError("pidfd_open利用不可")

    if not callable(getattr(signal, "pidfd_send_signal", None)):
        raise RuntimeError("pidfd_send_signal利用不可")

    fd = os.pidfd_open(os.getpid(), 0)
    os.close(fd)

    log_path = directory / "launcher.log"

    with log_path.open("xb") as output:
        process = subprocess.Popen(
            command,
            stdin=subprocess.DEVNULL,
            stdout=output,
            stderr=subprocess.STDOUT,
            start_new_session=True,
            cwd=ROOT,
        )

    deadline = time.monotonic() + START_TIMEOUT
    identity = None

    try:
        while time.monotonic() < deadline:
            if process.poll() is not None:
                raise RuntimeError(
                    f"起動直後に終了: {process.returncode}"
                )

            candidate = guard.read_identity(process.pid)

            if (
                candidate is not None
                and candidate.command == tuple(command)
            ):
                identity = candidate
                break

            time.sleep(0.02)

        if identity is None:
            raise RuntimeError("起動プロセス識別未確認")

        write_state(directory, identity, "starting")

        # runningはOSプロセスの存在を表す。
        # RFID機器接続成功を意味しない。
        write_state(directory, identity, "running")

        return identity

    except Exception:
        # 識別情報を取得できた場合だけ安全停止を試みる。
        # PID番号への直接killや強制終了は行わない。
        if identity is not None:
            if guard.request_stop(identity):
                guard.wait_stopped(
                    identity,
                    timeout=STOP_TIMEOUT,
                )

        raise


def main():
    parser = argparse.ArgumentParser(
        description="RFIDロガー管理"
    )

    parser.add_argument(
        "--state-dir",
        type=Path,
        default=DEFAULT_STATE_DIR,
    )

    commands = parser.add_subparsers(
        dest="action",
        required=True,
    )

    start = commands.add_parser("start")
    start.add_argument("config", type=Path)

    commands.add_parser("status")
    commands.add_parser("stop")

    args = parser.parse_args()

    try:
        with operation_lock(args.state_dir):

            if args.action == "start":
                identity = start_service(
                    args.state_dir,
                    args.config,
                )

                print(f"起動PID: {identity.pid}")
                print("OSプロセス起動確認: PASS")
                print("RFID接続状態: 未確認")

                return 0

            if args.action == "status":
                status = current_status(args.state_dir)
                print(f"管理状態: {status}")

                return 0

            if args.action == "stop":
                status = stop_service(args.state_dir)

                print(f"停止結果: {status}")
                print("RFID設定復帰: 別途ログ確認が必要")

                return 0 if status == "stopped" else 1

    except Exception as exc:
        print(f"管理処理異常: {exc}", file=sys.stderr)
        return 1

    return 1


if __name__ == "__main__":
    # サービス単独運転は正式な安全性評価が完了するまで禁止する。
    # GUIから利用する関数には影響しない。
    print(
        "サービス単独実行は禁止されています。"
        "RFID GUIを使用してください。",
        file=sys.stderr,
    )
    sys.exit(2)
