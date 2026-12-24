"""設定ファイルから評価済みRFIDロガーを起動する。

通信処理、安全ガード、機器設定復帰処理は変更しない。
設定検証だけを行う場合は --check を指定する。
"""

import argparse
import json
import math
import sys
import time
import os

from pathlib import Path

import rfid_logger_continuous as logger


# 許可された設定項目以外は受け付けない。
# 設定ファイルから任意の機器コマンドは指定できない。
ALLOWED_KEYS = {
    "connection",
    "port",
    "host",
    "tcp_port",
    "local_ip",
    "mode",
    "cooldown",
    "duration",
    "output_dir",
}

MAX_CONFIG_BYTES = 65536


def reject_duplicates(pairs):
    """同じ設定項目の二重定義を禁止する。"""
    result = {}

    for key, value in pairs:
        if key in result:
            raise ValueError(f"設定項目の重複: {key}")

        result[key] = value

    return result


def reject_constant(value):
    """JSON標準外のNaN、Infinityを禁止する。"""
    raise ValueError(f"不正な数値: {value}")


def load_config(path):
    """設定ファイルをUTF-8で読み込む。"""
    path = Path(path)

    with path.open("rb") as stream:
        raw = stream.read(MAX_CONFIG_BYTES + 1)

    if len(raw) > MAX_CONFIG_BYTES:
        raise ValueError("設定ファイルの容量超過")

    config = json.loads(
        raw.decode("utf-8-sig"),
        object_pairs_hook=reject_duplicates,
        parse_constant=reject_constant,
    )

    if not isinstance(config, dict):
        raise ValueError("設定の最上位はオブジェクトが必要")

    return config


def text_value(config, key, default=None):
    """空文字、制御文字、前後の空白を禁止する。"""
    value = config.get(key, default)

    if (
        not isinstance(value, str)
        or not value
        or value != value.strip()
        or any(ord(c) < 32 or ord(c) == 127 for c in value)
    ):
        raise ValueError(f"文字列設定異常: {key}")

    return value


def positive_number(config, key, default):
    """真偽値、非有限値、ゼロ、負数を禁止する。"""
    value = config.get(key, default)

    if type(value) not in (int, float):
        raise ValueError(f"数値設定異常: {key}")

    if not math.isfinite(value) or value <= 0:
        raise ValueError(f"数値範囲異常: {key}")

    return value


def build_arguments(config):
    """設定内容を既存ロガーの起動引数へ変換する。"""
    if not isinstance(config, dict):
        raise ValueError("設定形式異常")

    unknown = set(config) - ALLOWED_KEYS

    if unknown:
        raise ValueError(
            "未対応の設定項目: " + ", ".join(sorted(unknown))
        )

    connection = text_value(config, "connection")

    if connection not in ("usb", "lan"):
        raise ValueError("接続方式異常")

    arguments = ["--connection", connection]

    if connection == "usb":
        # USB設定にLAN専用項目が混在することを禁止する。
        if set(config) & {"host", "tcp_port", "local_ip"}:
            raise ValueError("USB設定にLAN専用項目あり")

        port = text_value(config, "port")
        arguments.append(f"--port={port}")

    else:
        if "port" in config:
            raise ValueError("LAN設定にUSB専用項目あり")

        host = text_value(config, "host")

        tcp_port = config.get("tcp_port", 9004)

        if type(tcp_port) is not int:
            raise ValueError("TCPポート番号の型異常")

        if not 1 <= tcp_port <= 65535:
            raise ValueError("TCPポート番号の範囲異常")

        arguments.extend([
            f"--host={host}",
            f"--tcp-port={tcp_port}",
        ])

        if "local_ip" in config:
            local_ip = text_value(config, "local_ip")
            arguments.append(f"--local-ip={local_ip}")

    mode = text_value(config, "mode", "all")

    if mode not in ("all", "cooldown"):
        raise ValueError("記録方式異常")

    cooldown = positive_number(config, "cooldown", 5.0)

    output_dir = text_value(config, "output_dir", "data")

    arguments.extend([
        f"--mode={mode}",
        f"--cooldown={cooldown}",
        f"--output-dir={output_dir}",
    ])

    # durationの省略は無期限運転を意味する。
    # nullは誤設定として拒否する。
    if "duration" in config:
        duration = positive_number(config, "duration", None)
        arguments.append(f"--duration={duration}")

    # 評価済みロガー自身の引数検証も通過させる。
    logger.parse_args(arguments)

    return arguments


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="TR3XM RFIDロガー設定起動"
    )

    parser.add_argument(
        "--config",
        required=True,
        help="JSON設定ファイル",
    )

    parser.add_argument(
        "--check",
        action="store_true",
        help="設定検証のみ。機器接続なし",
    )

    parser.add_argument("--service-state-dir", help=argparse.SUPPRESS)
    options = parser.parse_args(argv)

    try:
        config = load_config(options.config)
        arguments = build_arguments(config)

    except (OSError, ValueError, OverflowError) as exc:
        print(
            f"設定異常: {exc}",
            file=sys.stderr,
            flush=True,
        )
        return 2

    if options.check:
        print("設定検証: PASS", flush=True)
        print("RFID機器接続: なし", flush=True)
        return 0

    if options.service_state_dir:
        # 管理側が自PIDの記録を同期保存するまで機器を開かない。
        import rfid_service as service
        import rfid_process_guard as guard
        directory = Path(options.service_state_dir).resolve(strict=True)
        deadline = time.monotonic() + 5.0
        current = guard.read_identity(os.getpid())
        while time.monotonic() < deadline:
            if not (directory / "process.pending").exists():
                saved = service.read_state(directory)
                if saved is not None and saved[0] == current and saved[1] == "running":
                    service.ACTIVE_STATE_DIR = directory
                    break
            time.sleep(0.02)
        else:
            print("管理プロセス識別未確認", file=sys.stderr)
            return 1

    # シェルを介さず、既存ロガーのmainを呼び出す。
    # 終了コードも既存ロガーからそのまま返す。
    return logger.main(arguments)


if __name__ == "__main__":
    sys.exit(main())
