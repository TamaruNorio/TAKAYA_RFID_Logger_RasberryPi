"""連続Inventory専用のUID記録ポリシー。"""

import math
import re

from dataclasses import dataclass


DEFAULT_COOLDOWN = 5.0

MODE_ALL = "all"
MODE_COOLDOWN = "cooldown"

UID_PATTERN = re.compile(r"[0-9A-F]{16}")


@dataclass(frozen=True)
class RecordingEvent:
    """記録対象となったUIDと受信時刻。"""

    event: str
    uid: str
    timestamp: float


class ContinuousRecordingPolicy:
    """非同期UID受信に対応した記録ポリシー。

    通信処理や機器設定変更は行わない。
    時刻には単調増加時計の値を使用する。
    """

    def __init__(
        self,
        mode=MODE_ALL,
        cooldown=DEFAULT_COOLDOWN
    ):

        if mode not in (MODE_ALL, MODE_COOLDOWN):
            raise ValueError("未対応の記録モードです")

        if (
            isinstance(cooldown, bool)
            or not isinstance(cooldown, (int, float))
            or not math.isfinite(cooldown)
            or cooldown <= 0
        ):
            raise ValueError("抑制時間は正の有限値が必要です")

        self.mode = mode
        self.cooldown = float(cooldown)

        # UIDごとに最後に記録した時刻を保持する。
        self._last_recorded = {}

        # 時刻の逆行を検出するために使用する。
        self._last_time = None

    def observe(self, uid, now):
        """UIDを受信し、記録対象の場合だけイベントを返す。

        戻り値:
            RecordingEvent: 記録対象
            None: 重複抑制対象

        不正なUIDや時刻は例外として拒否する。
        """

        if (
            not isinstance(uid, str)
            or UID_PATTERN.fullmatch(uid) is None
        ):
            raise ValueError("UID形式が不正です")

        if (
            isinstance(now, bool)
            or not isinstance(now, (int, float))
            or not math.isfinite(now)
            or now < 0
        ):
            raise ValueError("受信時刻が不正です")

        now = float(now)

        if (
            self._last_time is not None
            and now < self._last_time
        ):
            raise ValueError("受信時刻が逆行しました")

        self._last_time = now

        # 全件記録ではUID履歴を保持する必要がない。
        if self.mode == MODE_ALL:
            return RecordingEvent("READ", uid, now)

        # 抑制期間を過ぎた履歴を除去する。
        # 長時間運転時の不要なメモリ増加を防止する。
        expired = [
            key
            for key, timestamp in self._last_recorded.items()
            if now - timestamp >= self.cooldown
        ]

        for key in expired:
            del self._last_recorded[key]

        previous = self._last_recorded.get(uid)

        if previous is not None:
            return None

        # 抑制された受信では記録時刻を更新しない。
        self._last_recorded[uid] = now

        return RecordingEvent("READ", uid, now)