#!/usr/bin/python3 -I
"""管理者権限でOSメタデータを照会する専用処理。RFIDは開かない。"""
import os
import ipaddress
import re
import stat
import sys
from pathlib import Path

NAMES={'rfid_logger.py','rfid_logger_usb.py','rfid_logger_recording.py','rfid_logger_continuous.py','rfid_launcher.py','rfid_service.py','rfid_safety_manage.py','step31_05_commission.py','rfid_safety_admin.py','rfid_safety_usb_adapter.py'}
CALLERS=NAMES-{'rfid_service.py','step31_05_commission.py','rfid_safety_admin.py','rfid_safety_usb_adapter.py'}

def require(value,message):
    if not value: raise RuntimeError(message)


def node(port):
    # デバイスノードを開かずlstatだけ行う。
    require(re.fullmatch(r"/dev/ttyUSB[0-9]+|/dev/serial/by-id/[^/]+",port), "USB経路形式異常")
    tty=Path(port).resolve(strict=True)
    require(re.fullmatch(r"/dev/ttyUSB[0-9]+",str(tty)),"USB経路解決異常")
    st=tty.lstat()
    require(stat.S_ISCHR(st.st_mode) and os.major(st.st_rdev)==188,'USBノード種別/major:minor変化')
    return st.st_dev,st.st_ino,st.st_rdev


def start_id(p):
    # /proc/PID/stat の第22フィールド。commに空白や括弧があっても処理する。
    raw=(p/'stat').read_text(errors='replace')
    return raw.rpartition(')')[2].split()[19]


def safe_name(p):
    try: text=(p/'comm').read_text(errors='replace').strip()
    except OSError: return '(不明)'
    return ''.join(c if 32<=ord(c)<127 else '?' for c in text)[:80]


def inspect_process(p, target_rdev, scan_args):
    """確認不能も返す。プロセスの消滅と権限拒否を区別する。"""
    pid=int(p.name);stage='stat/start';known=False;holders=[];closed=0
    try:
        first=start_id(p)
        if scan_args:
            stage='cmdline'
            args=(p/'cmdline').read_bytes().split(b'\0')
            known=any(Path(os.fsdecode(a)).name in NAMES or os.fsdecode(a)+'.py' in NAMES
                      for a in args if a)
        stage='fd一覧'
        fds=list((p/'fd').iterdir())
        stage='fd stat'
        for fd in fds:
            try: info=fd.stat()   # 参照先のメタデータのみ。デバイスをopenしない。
            except FileNotFoundError:
                closed+=1;continue
            if target_rdev is not None and stat.S_ISCHR(info.st_mode) and info.st_rdev==target_rdev: holders.append(fd.name)
        if closed:
            return pid,'確認途中FD消滅',known,holders,closed
        stage='stat/start再確認'
        if start_id(p)!=first:
            return pid, 'PID再利用/競合', known, holders, closed
    except (FileNotFoundError,ProcessLookupError):
        # PIDそのものが消えた場合のみ消滅として扱う。
        if not p.exists(): return pid,'消滅',known,holders,closed
        return pid,'確認不能:'+stage+' (ENOENT)',known,holders,closed
    except PermissionError:
        return pid,'確認不能:'+stage+' (EACCES)',known,holders,closed
    except (OSError,ValueError,IndexError) as exc:
        return pid,'確認不能:'+stage+' ('+type(exc).__name__+')',known,holders,closed
    return pid,'確認済み',known,holders,closed


def verify_caller(root, uid, pid, started, expected_fd, expected_node):
    """自登録候補PIDの例外は登録済みPID・開始ID・UID・スクリプト・FD全一致のみ。"""
    p=root/str(pid)
    require(p.stat().st_uid==uid and start_id(p)==started,'登録候補PID/UID/開始ID不一致')
    args=(p/'cmdline').read_bytes().split(b'\0')
    require(any(Path(os.fsdecode(arg)).name in CALLERS or os.fsdecode(arg)+'.py' in CALLERS
                for arg in args if arg), '未対応の起動入口')
    result=inspect_process(p,expected_node[2],True)
    require(result[1]=='確認済み','登録候補PID自身の情報異常')
    expected=[] if expected_fd is None else [str(expected_fd)]
    require(sorted(result[3])==expected,'登録候補PID自身のUSB FD数/番号不一致')
    if expected_fd is not None:
        info=(p/'fd'/str(expected_fd)).stat()
        require(stat.S_ISCHR(info.st_mode) and (info.st_dev,info.st_ino,info.st_rdev)==expected_node,'登録候補PID自身のUSB FD識別不一致')
    require(start_id(p)==started,'登録候補PIDの再利用/消滅')


def service_parent(root, caller, pid):
    """自身を起動したサービス管理プロセスだけを例外にする。FDは別途確認。"""
    try:
        fields=(root/str(caller)/'stat').read_text().rpartition(')')[2].split()
        if int(fields[1])!=pid or (root/str(pid)).stat().st_uid!=(root/str(caller)).stat().st_uid:
            return False
        args=(root/str(pid)/'cmdline').read_bytes().split(b'\0')
        return b'start' in args and any(Path(os.fsdecode(x)).name=='rfid_service.py' for x in args)
    except (OSError, ValueError, IndexError):
        return False


def scan_others(root, caller, rdev):
    """全可視PIDの既知起動経路とUSB FDを確認。不明を許可しない。"""
    seen=0; blockers=[]
    for p in sorted(root.iterdir(),key=lambda x:x.name):
        if not p.name.isdecimal(): continue
        pid=int(p.name)
        if pid in (caller,os.getpid()): continue
        result=inspect_process(p,rdev,True)
        seen+=1
        if result[1] not in ('確認済み','消滅'):
            blockers.append(f'{pid}:{result[1]}')
        if result[2] and not service_parent(root,caller,pid): blockers.append(f'{pid}:既知RFIDプロセス')
        if result[3]: blockers.append(f'{pid}:対象USB FD={",".join(result[3])}')
    return seen,blockers


def tcp_matches(text, peer, port, ipv6=False):
    """Linux TCP表の接続先・inodeを読む。
    TIME_WAITと、FDのない終了処理中のソケットだけを占有から除外する。
    """
    found=[]
    for row in text.splitlines()[1:]:
        fields=row.split()
        require(len(fields)>=10,'TCP表形式異常')
        host,remote_port=fields[2].split(':')
        raw=bytes.fromhex(host)
        if ipv6:
            require(len(raw)==16,'TCP6表形式異常')
            addr=ipaddress.IPv6Address(b''.join(raw[i:i+4][::-1] for i in range(0,16,4))).ipv4_mapped
        else:
            require(len(raw)==4,'TCP表形式異常')
            addr=ipaddress.IPv4Address(raw[::-1])
        if addr==peer and int(remote_port,16)==port:
            phase,inode=fields[3],int(fields[9])
            # FIN_WAIT1/2・LAST_ACK・CLOSINGでinode 0は閉鎖済みFD。
            # ESTABLISHED・SYN・CLOSE_WAITや所有FDのある状態は除外しない。
            if phase=='06' or (inode==0 and phase in ('04','05','09','0B')):
                continue
            found.append((phase,inode))
    return found


def verify_lan(root, uid, pid, started, fd, peer, port):
    p=root/str(pid)
    require(p.stat().st_uid==uid and start_id(p)==started,'LAN照会元不一致')
    args=(p/'cmdline').read_bytes().split(b'\0')
    require(any(Path(os.fsdecode(arg)).name in CALLERS or os.fsdecode(arg)+'.py' in CALLERS
                for arg in args if arg),'LAN起動入口不一致')
    require((p/'ns/net').stat().st_ino==(root/'self/ns/net').stat().st_ino,'別ネットワーク名前空間')
    matches=[]
    for n,v6 in [('tcp',False),('tcp6',True)]:
        matches.extend(tcp_matches((root/'net'/n).read_text(),peer,port,v6))
    if fd is None:
        require(not matches,'既存LAN接続あり')
    else:
        st=(p/'fd'/str(fd)).stat()
        require(stat.S_ISSOCK(st.st_mode) and matches==[('01',st.st_ino)],'LAN接続/自FD不一致')
    require(start_id(p)==started,'LAN照会元PID変化')


def main():
    require(os.geteuid()==0 and len(sys.argv) in (7,8),'管理者照会の実行条件異常')
    root=Path('/proc'); uid=int(os.environ['SUDO_UID']); require(uid>0,'照会元UID不正')
    if sys.argv[1]=='lan':
        require(len(sys.argv)==7,'LAN照会引数数異常')
        pid=int(sys.argv[2]); started=sys.argv[3]; fd=None if sys.argv[4]=='none' else int(sys.argv[4])
        peer=ipaddress.IPv4Address(sys.argv[5]); port=int(sys.argv[6])
        require(pid>1 and started.isdecimal() and (fd is None or fd>=0) and 1<=port<=65535,'LAN照会引数異常')
        verify_lan(root,uid,pid,started,fd,peer,port)
        seen,blockers=scan_others(root,pid,None)
        require(not blockers,'占有/確認不能: '+', '.join(blockers))
        verify_lan(root,uid,pid,started,fd,peer,port)
        expected_node=(0,int(peer),port)
    else:
        require(len(sys.argv)==8,'USB照会引数数異常')
        pid=int(sys.argv[1]); started=sys.argv[2]; fd=None if sys.argv[3]=='none' else int(sys.argv[3])
        port=sys.argv[4]; expected_node=tuple(int(v) for v in sys.argv[5:8])
        require(pid>1 and started.isdecimal() and (fd is None or fd>=0),'照会引数異常')
        require(node(port)==expected_node,'照会前のUSBノード変化')
        verify_caller(root,uid,pid,started,fd,expected_node)
        seen,blockers=scan_others(root,pid,expected_node[2])
        require(not blockers,'占有/確認不能: '+', '.join(blockers))
        verify_caller(root,uid,pid,started,fd,expected_node)
        require(node(port)==expected_node,'照会後のUSBノード変化')
    print(f'ADMIN SCAN PASS: 可視PID={seen} own_fd={"none" if fd is None else fd} node={":".join(map(str,expected_node))}',flush=True)


if __name__=='__main__':
    try: main()
    except Exception as exc:
        print('ADMIN SCAN HOLD: '+str(exc),flush=True);sys.exit(1)
