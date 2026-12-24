"""保存先の空き容量を確認する。機器操作は行わない。"""
import shutil

MIN_FREE_BYTES = 64 * 1024 * 1024

def require_space(path):
    """空き容量不足を例外として既存の異常停止経路へ通知する。"""
    free = shutil.disk_usage(path).free
    if free < MIN_FREE_BYTES:
        raise OSError(f"保存先の空き容量不足: {free} bytes (必要: {MIN_FREE_BYTES} bytes)")
