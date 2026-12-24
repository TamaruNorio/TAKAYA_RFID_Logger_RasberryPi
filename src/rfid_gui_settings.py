"""RFID GUIの利用者設定を保存・復元する。

RFID機器への接続、コマンド送信、運転開始は行わない。
"""

import math
import os
import tempfile
import json

from pathlib import Path

import rfid_launcher as launcher


SETTINGS_VERSION = 1

SETTINGS_PATH = (
    Path.home() / ".takaya_rfid" / "gui_settings.json"
)

DEFAULT_SETTINGS = {
    "version": SETTINGS_VERSION,
    "connection": "usb",
    "port": "/dev/ttyUSB0",
    "host": "192.0.2.1",
    "tcp_port": 9004,
    "local_ip": "",
    "mode": "cooldown",
    "cooldown": 5.0,
    "duration": 30.0,
}


def default_settings():
    """初期設定の独立したコピーを返す。"""

    return DEFAULT_SETTINGS.copy()


def validate_settings(settings):
    """USB・LAN双方の設定を既存ランチャーで検証する。"""

    if not isinstance(settings, dict):
        raise ValueError("設定形式異常")

    if set(settings) != set(DEFAULT_SETTINGS):
        raise ValueError("設定項目の不足または過剰")

    if (
        type(settings["version"]) is not int
        or settings["version"] != SETTINGS_VERSION
    ):
        raise ValueError("設定バージョン異常")

    if settings["connection"] not in ("usb", "lan"):
        raise ValueError("接続方式異常")

    duration = settings["duration"]

    # null はGUI保存形式だけで連続運転を表す。旧数値設定も維持する。
    if duration is not None and (
        type(duration) not in (int, float)
        or not math.isfinite(duration)
        or duration <= 0
    ):
        raise ValueError("運転時間は正の有限数、または連続運転です")

    if not isinstance(settings["local_ip"], str):
        raise ValueError("ローカルIP設定異常")

    common = {
        "mode": settings["mode"],
        "cooldown": settings["cooldown"],
        "output_dir": "data",
    }

    if duration is not None:
        common["duration"] = duration

    usb = {
        **common,
        "connection": "usb",
        "port": settings["port"],
    }

    lan = {
        **common,
        "connection": "lan",
        "host": settings["host"],
        "tcp_port": settings["tcp_port"],
    }

    if settings["local_ip"]:
        lan["local_ip"] = settings["local_ip"]

    # 設定検証のみ。機器には接続しない。
    launcher.build_arguments(usb)
    launcher.build_arguments(lan)

    return settings.copy()


def load_settings(path=SETTINGS_PATH):
    """保存済み設定を検証して読み込む。"""

    path = Path(path)

    try:
        settings = launcher.load_config(path)
    except FileNotFoundError:
        return default_settings()

    return validate_settings(settings)


def save_settings(settings, path=SETTINGS_PATH):
    """検証済み設定をアトミックに保存する。"""

    validated = validate_settings(settings)

    path = Path(path)

    path.parent.mkdir(
        mode=0o700,
        parents=True,
        exist_ok=True,
    )

    payload = json.dumps(
        validated,
        ensure_ascii=False,
        indent=2,
        allow_nan=False,
    ) + "\n"

    # 保存先と同じディレクトリーに一時ファイルを作る。
    # 書き込み途中の設定ファイルを読み込ませないため。
    fd, temporary = tempfile.mkstemp(
        prefix=".gui_settings_",
        suffix=".pending",
        dir=path.parent,
    )

    temporary = Path(temporary)

    # mkstempはLinuxで0600のファイルを作成する。
    # 失敗時の一時ファイルは原因調査用に残す。
    with os.fdopen(
        fd,
        "w",
        encoding="utf-8",
        newline="\n",
    ) as stream:
        stream.write(payload)
        stream.flush()
        os.fsync(stream.fileno())

    os.replace(temporary, path)

    return path
