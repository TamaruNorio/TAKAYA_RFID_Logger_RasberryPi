"""TAKAYA RFID 共通レスポンス解析プログラム。
開発候補版 v0.1.0。前回提示コードの処理を再構成した版。
通信・送信・機種別意味解析は対象外。正式な動作保証ではない。
"""
from dataclasses import dataclass, fields
from typing import Optional, Union

VERSION = "0.1.0"
STX = 0x02
ETX = 0x03
CR = 0x0D
HEADER_LENGTH = 4
FRAME_OVERHEAD = 7
MAX_DATA_LENGTH = 255
MAX_FRAME_LENGTH = MAX_DATA_LENGTH + FRAME_OVERHEAD
DEFAULT_TIMEOUT_MS = 500

@dataclass(frozen=True)
class ParseResult:
    """完成フレーム、保持量、今回の診断を不変の値で返す。"""
    # Python 3.9でも辞書を持たない固定フィールドと不変性を維持する。
    __slots__ = ("frames", "buffered_bytes", "diagnostics")

    frames: tuple[bytes, ...]
    buffered_bytes: int
    diagnostics: tuple[str, ...]

    # frozen/slots付きdataclassのコピー・pickle用の状態表現も維持する。
    def __getstate__(self):
        return [getattr(self, field.name) for field in fields(self)]

    def __setstate__(self, state):
        for field, value in zip(fields(self), state):
            object.__setattr__(self, field.name, value)

class ResponseParser:
    """RWごとに生成し、呼び出しは受信順に直列化する。"""
    def __init__(self, timeout_ms: int = DEFAULT_TIMEOUT_MS) -> None:
        if type(timeout_ms) is not int:
            raise TypeError("timeout_msは整数で指定してください。")
        if timeout_ms < 1:
            raise ValueError("timeout_msは1以上で指定してください。")
        self._timeout_ms = timeout_ms
        self._buffer = bytearray()
        self._candidate_started_ms: Optional[int] = None
        self._last_now_ms: Optional[int] = None

    @property
    def buffered_bytes(self) -> int:
        return len(self._buffer)

    @property
    def timeout_ms(self) -> int:
        return self._timeout_ms

    def _validate_time(self, now_ms: int) -> None:
        # 不正な引数では状態を変更しない。
        if type(now_ms) is not int:
            raise TypeError("now_msは整数で指定してください。")
        if now_ms < 0:
            raise ValueError("now_msは0以上で指定してください。")
        if self._last_now_ms is not None and now_ms < self._last_now_ms:
            raise ValueError("now_msが前回の時刻より小さくなっています。")

    def _consume(self, count: int) -> None:
        # 先頭候補が変わるため期限の起点を解除する。
        del self._buffer[:count]
        self._candidate_started_ms = None

    def _discard_candidate(self, category: str, diagnostics: list[str]) -> None:
        diagnostics.append(f"{category}: 候補先頭1バイトを破棄")
        self._consume(1)

    def _parse_buffer(self, now_ms: int, frames: list[bytes], diagnostics: list[str]) -> None:
        while self._buffer:
            if self._buffer[0] != STX:
                next_stx = self._buffer.find(bytes((STX,)))
                discard_count = len(self._buffer) if next_stx < 0 else next_stx
                diagnostics.append(f"Noise: {discard_count}バイト破棄")
                self._consume(discard_count)
                continue
            if self._candidate_started_ms is None:
                self._candidate_started_ms = now_ms
            if len(self._buffer) < HEADER_LENGTH:
                return
            data_length = self._buffer[3]
            frame_length = data_length + FRAME_OVERHEAD
            if len(self._buffer) < frame_length:
                return
            etx_index = data_length + 4
            sum_index = data_length + 5
            cr_index = data_length + 6
            # 固定設計の検査順序を維持する。
            if self._buffer[cr_index] != CR:
                self._discard_candidate("CR", diagnostics)
                continue
            if self._buffer[etx_index] != ETX:
                self._discard_candidate("ETX", diagnostics)
                continue
            calculated_sum = sum(self._buffer[:sum_index]) & 0xFF
            received_sum = self._buffer[sum_index]
            if calculated_sum != received_sum:
                self._discard_candidate("SUM", diagnostics)
                continue
            frame = bytes(self._buffer[:frame_length])
            frames.append(frame)
            self._consume(frame_length)
        self._candidate_started_ms = None

    def _expire_candidate(self, now_ms: int, frames: list[bytes], diagnostics: list[str]) -> None:
        if not self._buffer:
            return
        if self._candidate_started_ms is None:
            return
        elapsed_ms = now_ms - self._candidate_started_ms
        if elapsed_ms < self._timeout_ms:
            return
        self._discard_candidate("FrameTimeout", diagnostics)
        self._parse_buffer(now_ms, frames, diagnostics)

    def _make_result(self, frames: list[bytes], diagnostics: list[str]) -> ParseResult:
        return ParseResult(tuple(frames), len(self._buffer), tuple(diagnostics))

    def append(self, data: Union[bytes, bytearray], now_ms: int) -> ParseResult:
        """受信済みデータを追加。時刻は非負・非減少の単調時刻ms。"""
        if not isinstance(data, (bytes, bytearray)):
            raise TypeError("dataはbytesまたはbytearrayで指定してください。")
        self._validate_time(now_ms)
        incoming = bytes(data)
        self._last_now_ms = now_ms
        frames: list[bytes] = []
        diagnostics: list[str] = []
        # 期限ちょうどでは新規データ追加より先に失効させる。
        self._expire_candidate(now_ms, frames, diagnostics)
        for value in incoming:
            self._buffer.append(value)
            self._parse_buffer(now_ms, frames, diagnostics)
        return self._make_result(frames, diagnostics)

    def check_timeout(self, now_ms: int) -> ParseResult:
        """無受信時の期限処理。返却された完成フレームも処理すること。"""
        return self.append(b"", now_ms)
