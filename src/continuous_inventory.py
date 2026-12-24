"""TR3XM-SU01連続Inventory通信制御の基礎モジュール。

このモジュールは通信フレームと状態を管理する。
シリアルポートの直接操作は行わない。
"""

from dataclasses import dataclass
from enum import Enum

from common.response_parser import ResponseParser


STX = 0x02
ETX = 0x03
CR = 0x0D

ADDRESS = 0x00

CMD_ACK = 0x30
CMD_NACK = 0x31
CMD_UID = 0x64
CMD_READ_MODE = 0x4F
CMD_WRITE_MODE = 0x4E

MODE_COMMAND = 0x00
MODE_CONTINUOUS = 0x50

RAM_ONLY = 0x00

# 既存ガードと同じ条件を要求する。
# 19200bps、アンチコリジョン有効、連続読み取り。
REQUIRED_FLAGS_MASK = 0xCC
REQUIRED_FLAGS_VALUE = 0x0C


class ProtocolError(Exception):
    """通信プロトコル異常。"""


class State(Enum):
    """連続Inventoryの通信状態。"""

    IDLE = "IDLE"
    STARTING = "STARTING"
    RUNNING = "RUNNING"
    STOPPING = "STOPPING"
    DRAINING = "DRAINING"
    ERROR = "ERROR"


@dataclass(frozen=True)
class ModeSettings:
    """確認済みの動作設定。"""

    mode: int
    flags: int


@dataclass(frozen=True)
class ResponseEvent:
    """受信フレームの意味的な分類結果。"""

    kind: str
    uid: str = ""


def build_frame(command, data):
    """共通通信フレームを生成する。"""

    body = bytes([
        STX,
        ADDRESS,
        command,
        len(data)
    ]) + data + bytes([ETX])

    return body + bytes([
        sum(body) & 0xFF,
        CR
    ])


def validate_frame(frame):
    """受信済みフレームの基本構造を確認する。"""

    if len(frame) < 7:
        raise ProtocolError("フレーム長不足")

    if frame[0] != STX or frame[1] != ADDRESS:
        raise ProtocolError("ヘッダー異常")

    if len(frame) != frame[3] + 7:
        raise ProtocolError("データ長異常")

    if frame[-3] != ETX or frame[-1] != CR:
        raise ProtocolError("終端異常")

    if frame[-2] != (sum(frame[:-2]) & 0xFF):
        raise ProtocolError("SUM異常")

    return frame[2], frame[4:-3]


def build_read_mode():
    """動作モード読み取りコマンド。"""

    return build_frame(CMD_READ_MODE, b"\x00")


def parse_mode_response(frame):
    """動作モード読み取り応答を検査する。"""

    command, data = validate_frame(frame)

    if command != CMD_ACK or len(data) != 9:
        raise ProtocolError("動作モード応答異常")

    if data[0] != 0:
        raise ProtocolError("詳細コマンド異常")

    if data[1] not in (MODE_COMMAND, MODE_CONTINUOUS):
        raise ProtocolError("対象外の動作モード")

    if data[2] != 0 or any(data[4:]):
        raise ProtocolError("予約領域異常")

    if data[3] & 0x03:
        raise ProtocolError("予約ビット異常")

    return ModeSettings(data[1], data[3])


def validate_start_settings(settings):
    """開始前の動作設定条件を確認する。"""

    if not isinstance(settings, ModeSettings):
        raise ProtocolError("設定情報が不正")

    if settings.mode != MODE_COMMAND:
        raise ProtocolError("コマンドモードではない")

    if type(settings.flags) is not int:
        raise ProtocolError("動作設定値の型異常")

    if not 0 <= settings.flags <= 255:
        raise ProtocolError("動作設定値の範囲異常")

    if settings.flags & 0x03:
        raise ProtocolError("予約ビット異常")

    if (
        settings.flags & REQUIRED_FLAGS_MASK
    ) != REQUIRED_FLAGS_VALUE:
        raise ProtocolError("既存安全条件との不一致")


def build_mode_change(settings, target_mode):
    """確認済み設定を保持したRAM変更コマンド。"""

    validate_start_settings(settings)

    if target_mode not in (
        MODE_COMMAND,
        MODE_CONTINUOUS
    ):
        raise ProtocolError("対象外の変更先モード")

    return build_frame(
        CMD_WRITE_MODE,
        bytes([
            RAM_ONLY,
            target_mode,
            0,
            settings.flags,
            0,
            0,
            0
        ])
    )


def classify_response(frame):
    """ACK、NACK、UIDを振り分ける。"""

    command, data = validate_frame(frame)

    if command == CMD_ACK and len(data) == 0:
        return ResponseEvent("ACK")

    # NACKの詳細内容は解釈しない。
    # 正常終了として扱うことは禁止する。
    if command == CMD_NACK:
        return ResponseEvent("NACK")

    if command == CMD_UID and len(data) == 8:
        uid = data[::-1].hex().upper()
        return ResponseEvent("UID", uid)

    raise ProtocolError("対象外のレスポンス")


class ContinuousInventory:
    """通信状態と復帰確認を管理する。

    開始前に既存の機種・設定ガードが必要。
    このクラスだけでは実機送信を許可しない。
    """

    def __init__(self):

        self.state = State.IDLE
        self.parser = ResponseParser()

        self._settings = None
        self._restore_required = False

    @property
    def restore_required(self):
        """コマンドモードへの復帰確認が必要か。"""

        return self._restore_required

    def prepare_start(self, settings):
        """開始コマンドを生成し、復帰義務を保持する。"""

        if self.state != State.IDLE:
            raise ProtocolError("開始可能な状態ではない")

        command = build_mode_change(
            settings, MODE_CONTINUOUS
        )

        self._settings = settings

        # 送信後にACKが消失する場合も考慮する。
        # 送信前から復帰確認が必要な状態とする。
        self._restore_required = True
        self.state = State.STARTING

        return command

    def prepare_stop(self):
        """開始前の設定を保持した復帰コマンドを生成する。"""

        if not self._restore_required:
            raise ProtocolError("復帰対象が存在しない")

        if self._settings is None:
            raise ProtocolError("開始前設定が存在しない")

        if self.state not in (
            State.STARTING,
            State.RUNNING,
            State.ERROR
        ):
            raise ProtocolError("停止可能な状態ではない")

        command = build_mode_change(
            self._settings,
            MODE_COMMAND
        )

        self.state = State.STOPPING

        return command

    def mark_error(self):
        """異常状態へ移行する。

        復帰義務は解除しない。
        """

        self.state = State.ERROR

    def handle_frame(self, frame):
        """受信フレームを状態に応じて処理する。"""

        try:
            event = classify_response(frame)

            if event.kind == "NACK":
                raise ProtocolError("NACKを受信")

            if self.state == State.STARTING:

                if event.kind == "ACK":
                    self.state = State.RUNNING
                    return event

                # ACKより先にUIDが届いた場合は、
                # 開始確定前のUIDとして区別する。
                if event.kind == "UID":
                    return ResponseEvent(
                        "EARLY_UID", event.uid
                    )

            elif self.state == State.RUNNING:

                if event.kind == "UID":
                    return event

            elif self.state == State.STOPPING:

                if event.kind == "ACK":
                    self.state = State.DRAINING
                    return event

                if event.kind == "UID":
                    return ResponseEvent(
                        "LATE_UID", event.uid
                    )

            elif self.state == State.DRAINING:

                if event.kind == "UID":
                    return ResponseEvent(
                        "LATE_UID", event.uid
                    )

            raise ProtocolError(
                "現在の状態で許可されないレスポンス"
            )

        except ProtocolError:

            self.mark_error()
            raise

    def confirm_restored(self, response):
        """読み取り応答で復帰と設定保持を確認する。"""

        if self.state != State.DRAINING:
            raise ProtocolError("復帰確認可能な状態ではない")

        try:
            settings = parse_mode_response(response)

            if settings != self._settings:
                raise ProtocolError(
                    "復帰後の設定が開始前と一致しない"
                )

            if self.parser.buffered_bytes:
                raise ProtocolError(
                    "未処理の受信データが残っている"
                )

        except ProtocolError:

            self.mark_error()
            raise

        self._restore_required = False
        self._settings = None
        self.state = State.IDLE