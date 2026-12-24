"""追記型 events.csv の増分読み込み。RFID通信には関与しない。"""
import csv
import sqlite3
from collections import deque


class RecordTail:
    LIMIT = 1000
    CHUNK = 65536
    MAX_LINE = 4096
    HEADER = ['timestamp', 'event', 'uid']

    def __init__(self):
        # 空のファイル名はSQLiteの一時DB。UID全件をPythonに保持しない。
        self.db = sqlite3.connect('')
        self.db.execute('PRAGMA temp_store=FILE')
        self.db.execute('PRAGMA cache_size=-1024')
        self.db.execute('CREATE TABLE uids (uid TEXT PRIMARY KEY)')
        self.reset()

    def reset(self):
        self.db.execute('DELETE FROM uids')
        self.db.commit()
        self.identity = None
        self.offset = 0
        self.pending = b''
        self.header = False
        self.count = self.unique = 0

    def close(self):
        self.db.close()

    def read(self, path):
        """最大64KiBを処理。終了後も次回更新で残りを読み込む。"""
        with path.open('rb') as stream:
            import os
            stat = os.fstat(stream.fileno())
            identity = (path, stat.st_dev, stat.st_ino)
            reset = identity != self.identity or stat.st_size < self.offset
            if reset:
                self.reset()
                self.identity = identity
            stream.seek(self.offset)
            data = stream.read(self.CHUNK)
        parts = (self.pending + data).split(b'\n')
        pending = parts.pop()
        if len(pending) > self.MAX_LINE or any(len(p) > self.MAX_LINE for p in parts):
            raise ValueError('CSV行が長すぎます')
        header = self.header
        rows = deque(maxlen=self.LIMIT)
        count = unique = 0
        # DB更新に失敗した場合は読み取り位置も進めない。
        with self.db:
            for part in parts:
                line = part.decode('utf-8-sig' if not header else 'utf-8').rstrip('\r')
                row = next(csv.reader([line], strict=True))
                if not header:
                    if row != self.HEADER:
                        raise ValueError('CSVヘッダー異常')
                    header = True
                    continue
                if len(row) != 3 or not row[2]:
                    raise ValueError('CSV記録形式異常')
                count += 1
                unique += self.db.execute('INSERT OR IGNORE INTO uids VALUES (?)', (row[2],)).rowcount
                rows.append(tuple(row))
        self.header = header
        self.pending = pending
        self.offset += len(data)
        self.count += count
        self.unique += unique
        return reset, rows
