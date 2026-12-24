"""追記型ログの増分監視。原本ログは変更しない。"""
import os
import re
from collections import deque

def parse_metrics(text, previous=("未計測", "未計測")):
    """運転中の進捗と終了時の集計を時系列順に解析する。"""

    received, suppressed = previous

    for line in text.splitlines():

        # 運転中の5秒周期の進捗情報を取得する。
        progress = re.search(
            r"運転進捗:\s*[\d.]+秒\s*/\s*"
            r"受信\s*(\d+)件\s*/\s*"
            r"記録\s*(\d+)件\s*/\s*"
            r"抑制\s*(\d+)件",
            line,
        )

        if progress:
            received = progress.group(1)
            suppressed = progress.group(3)

        # 正常終了時は最終確定件数で更新する。
        final_received = re.search(
            r"正常UID受信件数:\s*(\d+)",
            line,
        )

        if final_received:
            received = final_received.group(1)

        final_suppressed = re.search(
            r"重複抑制件数:\s*(\d+)",
            line,
        )

        if final_suppressed:
            suppressed = final_suppressed.group(1)

    return received, suppressed


class LogTail:
    CHUNK = 65536
    LIMIT = 1000
    MAX_LINE = 65536
    REQUIRED = ("開始ACK: PASS", "停止ACK: PASS",
                "停止後残存データ: なし", "開始前設定への復帰: PASS", "正常終了")

    def __init__(self):
        self.identity = None
        self.offset = 0
        self.pending = b""
        self.lines = deque(maxlen=self.LIMIT)
        self.seen = set()
        self.started = False
        self.metrics = ("未計測", "未計測")
        self.eof = False

    def update(self, path, final=False):
        self.eof = False
        with path.open("rb") as stream:
            stat = os.fstat(stream.fileno())
            identity = (stat.st_dev, stat.st_ino)
            if self.identity is not None and (identity != self.identity or stat.st_size < self.offset):
                raise OSError("運転ログの置換・切り詰めを検出しました")
            self.identity = identity
            stream.seek(self.offset)
            data = stream.read(self.CHUNK)
            self.offset += len(data)
            self.eof = self.offset >= os.fstat(stream.fileno()).st_size
        parts = (self.pending + data).split(b"\n")
        self.pending = parts.pop()
        if final and self.eof and self.pending:
            parts.append(self.pending)
            self.pending = b""
        if len(self.pending) > self.MAX_LINE or any(len(x) > self.MAX_LINE for x in parts):
            raise ValueError("運転ログ行が長すぎます")
        for part in parts:
            line = part.decode("utf-8", errors="replace").rstrip("\r")
            self.lines.append(line + "\n")
            self.seen.update(item for item in self.REQUIRED if item in line)
            self.started |= "連続読み取り開始" in line
            self.metrics = parse_metrics(line, self.metrics)

    def text(self):
        return "".join(self.lines)
