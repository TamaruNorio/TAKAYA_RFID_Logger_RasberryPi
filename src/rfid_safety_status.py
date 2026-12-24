"""USB/LAN安全状態・原本SHA256を読み取る。機器操作・変更なし。"""
import os
import sys
from rfid_operation_lock import operation_lock
import rfid_safety_state as state
from rfid_usb_identity import sha256


def describe(fd, label):
    raw = state.read_bytes(fd,state.STATE)
    rec = state.decode(raw)
    print(f"{label}: 状態確認中 / STATE SHA256: {sha256(raw)}")
    if state.PENDING in os.listdir(fd):
        print(f"{label} PENDING SHA256: {sha256(state.read_bytes(fd,state.PENDING))}")
    state.assert_no_pending(fd)
    count = state.verify_audit(fd,rec)
    remaining = state.MAX_CHAIN - count

    if remaining <= 100:
        print(f"{label} 警告: 運転管理記録の保存上限に近づいています（残り{remaining}件）。記録を削除せず管理者に相談してください。")
    ready = rec.phase == "CLEAN" and remaining > 0
    print(f"{label}: " + ("運転準備完了（管理記録の確認）" if ready else "運転開始不可。管理者に相談してください。"))
    return ready


def main():
    try:
        with operation_lock() as fd:
            names=set(os.listdir(fd))
            ok=True
            if names-{"operation.lock","lan"}:
                try:ok=describe(fd,"USB") and ok
                except Exception as exc:print("USB 運転開始不可: "+str(exc));ok=False
            else:print("USB: 未登録")
            if "lan" in names:
                child=state.open_lan_directory(fd)
                try:
                    try:ok=describe(child,"LAN") and ok
                    except Exception as exc:print("LAN 運転開始不可: "+str(exc));ok=False
                finally:os.close(child)
            else:print("LAN: 未登録")
            return 0 if ok and names!={"operation.lock"} else 1
    except Exception as exc:
        print("安全確認不能: "+str(exc),file=sys.stderr)
        return 1

if __name__=="__main__":
    sys.exit(main())
