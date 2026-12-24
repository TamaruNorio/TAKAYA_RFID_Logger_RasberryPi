"""連続Inventory用の消音・CSV記録統合処理。

通信ポートの直接操作は行わない。
既存の安全ガードと通信状態管理を維持する。
"""

import csv
import time
from datetime import datetime

from continuous_inventory import (
    ContinuousInventory,
    ProtocolError,
    State,
    validate_frame,
    build_frame,
    CMD_WRITE_MODE,
    MODE_CONTINUOUS,
)

from continuous_recording_policy import (
    ContinuousRecordingPolicy,
)


BUZZER_MASK = 0x10


class SilentInventory(ContinuousInventory):
    """開始時だけブザーを無効化する。"""

    def prepare_start(self, settings):
        # 元の設定を保存する既存処理を使用する。
        command = super().prepare_start(settings)

        cmd, data = validate_frame(command)

        if (
            cmd != CMD_WRITE_MODE
            or len(data) != 7
            or data[0] != 0
            or data[1] != MODE_CONTINUOUS
        ):
            self.mark_error()
            raise ProtocolError("開始コマンド異常")

        # RAM変更コマンドのブザービットだけを解除する。
        payload = bytearray(data)
        payload[3] &= ~BUZZER_MASK

        return build_frame(cmd, bytes(payload))

    # 停止処理は継承元を使用する。
    # 開始前の設定値をそのまま復元する。


class ContinuousRecorder:
    """正常運転中のUIDをCSVへ記録する。"""

    def __init__(self, stream, mode="all", cooldown=5.0, tag_stream=None):
        self.inventory = SilentInventory()

        self.policy = ContinuousRecordingPolicy(
            mode=mode,
            cooldown=cooldown,
        )

        self.tag_stream = tag_stream
        self.stream = stream
        self.writer = csv.writer(stream)

        self.writer.writerow([
            "timestamp",
            "event",
            "uid",
        ])

        self.stream.flush()

        self.received = 0
        self.recorded = 0
        self.suppressed = 0
        self.early = 0
        self.late = 0

    def feed(self, data, now=None):
        """受信データを解析し、記録対象UIDを保存する。"""

        if now is None:
            now = time.monotonic()

        result = self.inventory.parser.append(
            data,
            int(now * 1000),
        )

        if result.diagnostics:
            self.inventory.mark_error()
            raise ProtocolError(
                "受信解析異常: "
                + "; ".join(result.diagnostics)
            )

        events = []

        for frame in result.frames:
            event = self.inventory.handle_frame(frame)
            events.append(event)

            if event.kind == "EARLY_UID":
                self.early += 1
                continue

            if event.kind == "LATE_UID":
                self.late += 1
                continue

            if event.kind != "UID":
                continue

            self.received += 1

            record = self.policy.observe(event.uid, now)

            if record is None:
                self.suppressed += 1
                self._tag(event.uid, False)
                continue

            timestamp = datetime.now().astimezone().isoformat(
                timespec="milliseconds"
            )

            self.writer.writerow([
                timestamp,
                record.event,
                record.uid,
            ])

            self.stream.flush()
            self.recorded += 1
            self._tag(event.uid, True)

        return events

    def _tag(self, uid, recorded):
        # 正常UIDのみ、CSV記録結果確定後に集計証跡へ追記する。
        if self.tag_stream is not None:
            self.tag_stream.write(f"{uid},{int(recorded)}\n")
            self.tag_stream.flush()
