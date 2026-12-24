"""重複抑制前の受信証跡を増分集計する。通信処理には関与しない。"""
import re
import sqlite3

class TagTail:
    LIMIT = 1000
    def __init__(self):
        self.db = sqlite3.connect('')
        self.db.execute('PRAGMA cache_size=-1024')
        self.db.execute('CREATE TABLE tags(uid TEXT PRIMARY KEY, n INTEGER)')
        self.reset()
    def reset(self):
        with self.db:
            self.db.execute('DELETE FROM tags')
        self.offset = 0
        self.pending = b''
        self.identity = None
        self.received = self.recorded = self.suppressed = self.unique = 0
    def close(self):
        self.db.close()
    def read(self, path):
        import os
        with path.open('rb') as f:
            st = os.fstat(f.fileno())
            identity = (path, st.st_dev, st.st_ino)
            if self.identity is None:
                self.identity = identity
            elif identity != self.identity or st.st_size < self.offset:
                raise ValueError("受信集計ファイルの置換または縮小")
            f.seek(self.offset)
            data = f.read(65536)
        if not data:
            return False
        lines = (self.pending + data).split(b'\n')
        pending = lines.pop()
        if len(pending) > 18:
            raise ValueError('受信集計行異常')
        recorded = unique = 0
        with self.db:
            for line in lines:
                if not re.fullmatch(rb'[0-9A-F]{16},[01]', line):
                    raise ValueError('受信集計形式異常')
                uid = line[:16].decode('ascii')
                unique += self.db.execute('INSERT OR IGNORE INTO tags VALUES (?,0)', (uid,)).rowcount
                self.db.execute('UPDATE tags SET n=n+1 WHERE uid=?', (uid,))
                recorded += line[-1:] == b'1'
        self.offset += len(data)
        self.pending = pending
        self.received += len(lines)
        self.recorded += recorded
        self.suppressed += len(lines)-recorded
        self.unique += unique
        return bool(lines)
    def final_complete(self, path):
        """書き手終了後のみ呼ぶ。末尾の不完全行は正常扱いしない。"""
        st = path.stat()
        if self.identity is None:
            return False
        if self.identity != (path, st.st_dev, st.st_ino) or st.st_size < self.offset:
            raise ValueError("受信集計ファイルの置換または縮小")
        if self.offset != st.st_size:
            return False
        if self.pending:
            raise ValueError("受信集計の末尾が不完全です")
        return True

    def rows(self):
        return self.db.execute('SELECT uid,n FROM tags ORDER BY uid LIMIT ?', (self.LIMIT,)).fetchall()
