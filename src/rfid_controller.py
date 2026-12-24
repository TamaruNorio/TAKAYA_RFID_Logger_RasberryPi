"""GUIからRFIDロガーを管理する。

RFID通信処理は既存ランチャーへ委譲する。
同一管理クラスが起動したプロセスだけを停止する。
"""

import os
import signal
import subprocess
import sys
import time

from pathlib import Path

import rfid_process_guard as guard
import rfid_service as service
import rfid_launcher as launcher
from rfid_log_tail import LogTail




def guarded_popen(popen, *args, **kwargs):
    """残存プロセスがない場合だけ子プロセスを起動する。"""
    from rfid_orphan_guard import scan_processes

    try:
        result = scan_processes()
    except Exception as exc:
        raise OSError(
            "運転プロセスの確認に失敗したため起動を禁止しました"
        ) from exc

    if result.blocked:
        raise OSError(
            "残存または確認不能な運転プロセスがあるため"
            "起動を禁止しました。"
            f" 検出PID={result.matches}"
            f" 確認不能PID={result.uncertain}"
        )

    return popen(*args, **kwargs)

class LoggerController:
    """単一の操作スレッドから使用する管理クラス。"""

    def __init__(self):
        self.process = None
        self.identity = None
        self.log_path = None
        self.log_tail = LogTail()
        self.log_fault = ""
        self.state = "idle"
        self.error = ""
        self.stop_deadline = None

    def start(self, config, log_path):
        """設定確認後にロガーを起動する。"""

        if self.state not in ("idle", "stopped"):
            raise RuntimeError("現在の状態では起動できません")

        if self.process is not None:
            if self.process.poll() is None:
                raise RuntimeError("既存プロセスが運転中です")

        if sys.platform != "linux":
            raise RuntimeError("実機運転はLinux専用です")

        if not callable(getattr(os, "pidfd_open", None)):
            raise RuntimeError("pidfd利用不可")

        if not callable(getattr(signal, "pidfd_send_signal", None)):
            raise RuntimeError("安全停止機能利用不可")

        config = Path(config).resolve(strict=True)

        # 機器接続前に設定ファイルを検証する。
        settings = launcher.load_config(config)
        launcher.build_arguments(settings)

        command = service.build_command(config)

        self.log_path = Path(log_path).resolve()
        self.log_tail = LogTail()
        self.log_fault = ""
        self.identity = None
        self.error = ""
        self.stop_deadline = None
        self.state = "starting"

        try:
            with self.log_path.open("xb") as output:
                self.process = guarded_popen(subprocess.Popen,
                    command,
                    stdin=subprocess.DEVNULL,
                    stdout=output,
                    stderr=subprocess.STDOUT,
                    cwd=service.ROOT,
                    start_new_session=True,
                )

            deadline = time.monotonic() + 3.0

            while time.monotonic() < deadline:
                if self.process.poll() is not None:
                    raise RuntimeError("起動直後に終了しました")

                candidate = guard.read_identity(
                    self.process.pid
                )

                if (
                    candidate is not None
                    and candidate.command == tuple(command)
                ):
                    self.identity = candidate
                    return candidate.pid

                time.sleep(0.02)

            raise RuntimeError("プロセス識別確認失敗")

        except Exception as exc:
            self.state = "error"
            self.error = str(exc)
            raise

    def read_log(self):
        """現在の運転ログを取得する。"""

        return self.log_tail.text()

    def refresh(self):
        """GUIから定期的に状態を更新する。"""

        if self.process is None:
            return self.state

        code = self.process.poll()

        try:
            self.log_tail.update(self.log_path, final=code is not None)
        except (OSError, ValueError) as exc:
            # 運転中は停止操作を妨げず、終了判定は必ず失敗させる。
            self.log_fault = str(exc)
        if code is not None:
            if not self.log_tail.eof and not self.log_fault:
                return self.state
            if code == 0 and not self.log_fault and all(
                item in self.log_tail.seen for item in LogTail.REQUIRED
            ):
                self.state = "stopped"
            else:
                self.state = "error"
                self.error = (
                    f"正常終了・設定復帰未確認: {code} {self.log_fault}"
                )

            return self.state

        if self.state == "stopping":
            if (
                self.stop_deadline is not None
                and time.monotonic() >= self.stop_deadline
            ):
                self.state = "error"
                self.error = "停止確認タイムアウト"

            return self.state

        if self.state == "starting":
            if self.log_tail.started:
                self.state = "running"

        return self.state

    def worker_exited(self):
        return self.process is None or self.process.poll() is not None

    def stop(self):
        """識別情報が一致する対象だけに停止要求する。"""

        self.refresh()

        if self.state != "running":
            return False

        if self.identity is None:
            self.state = "error"
            self.error = "停止対象の識別情報なし"
            return False

        if not guard.request_stop(self.identity):
            self.state = "error"
            self.error = "安全停止要求拒否"
            return False

        self.state = "stopping"
        self.stop_deadline = time.monotonic() + 15.0

        return True
