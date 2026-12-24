"""機器操作を伴わない状態照会をGUIスレッドから分離する。"""
import subprocess
import sys
import threading
import queue
import time


class RecoveryCheck:
    def __init__(self, root, clock=time.monotonic, runner=subprocess.run):
        self.root = root
        self.clock = clock
        self.runner = runner
        self.results = queue.Queue()
        self.pending = False
        self.last = float('-inf')
        self.generation = 0
        self.eligible = False

    def _query(self, generation):
        try:
            result = self.runner(
                [sys.executable, '-B', str(self.root / 'src/rfid_safety_status.py')],
                capture_output=True, text=True, encoding='utf-8', timeout=2)
            ready = result.returncode == 0 and not result.stderr
            notice = ('安全管理記録確認済み。終了後に再起動してください。' if ready else
                      '安全状態未確認。管理者に相談してください。終了しても保留記録は維持されます。')
        except Exception:
            notice = '安全状態を照会できません。管理者に相談してください。'
        self.results.put((generation, notice))

    def poll(self, eligible):
        if eligible != self.eligible:
            self.generation += 1
            self.eligible = eligible
        notice = None
        try:
            generation, result = self.results.get_nowait()
            self.pending = False
            if eligible and generation == self.generation:
                notice = result
        except queue.Empty:
            pass
        now = self.clock()
        if eligible and not self.pending and now - self.last >= 5:
            self.pending = True
            self.last = now
            threading.Thread(target=self._query, args=(self.generation,), daemon=True).start()
        return notice
