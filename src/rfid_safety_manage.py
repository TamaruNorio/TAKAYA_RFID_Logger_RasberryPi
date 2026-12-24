"""明示的な初回安全登録・異常解除（既存5読み取りのみ）。

通常運転からは呼ばない。RAM・不揮発設定・RF制御は送信しない。
管理者は対象機器と他の制御ソフトの停止を確認してから実行する。
"""
import argparse
import ipaddress
import os
import sys
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
import rfid_operation_lock as lock
import rfid_safety_state as state
import rfid_safety_admin as admin
import rfid_safety_provider as provider
import rfid_usb_identity as identity
from rfid_lan_identity import LanBinding, verify_socket
from rfid_safe_usb_transport import (exclusive_serial, scan_installed, scan_lan_installed,
                                     verify_helper, legacy_clear, require)


@dataclass(frozen=True)
class LANObservation:
    binding: LanBinding
    node: tuple

    def matches(self, binding):
        return self.binding == binding


class ReadOnlyPort:
    """登録・解除用の固定5読み取り。短い送信も再試行しない。"""
    def __init__(self, driver):
        self.driver = driver
        self.index = 0
        self.opened = False

    @property
    def is_open(self):
        return self.driver.is_open

    @property
    def sock(self):
        return self.driver.sock

    @property
    def in_waiting(self):
        return self.driver.in_waiting

    def fileno(self):
        return self.driver.fileno()

    def open(self):
        require(not self.opened and not self.is_open, '再オープン禁止')
        self.opened = True
        self.driver.open()

    def close(self):
        self.driver.close()

    def read(self, size):
        require(type(size) is int and size == 1, '許可外受信')
        return self.driver.read(size)

    def write(self, frame):
        require(self.is_open and self.index < len(provider.SEQUENCE)
                and frame == bytes.fromhex(provider.SEQUENCE[self.index][2]), '管理TX許可外')
        self.index += 1
        return self.driver.write(frame)


class Adapter:
    """通信先ごとの既存トランスポートとOS照会を使用する。"""
    def __init__(self, approval):
        self.approval = approval
        self.endpoint = approval.endpoint

    def observe(self, path):
        if self.endpoint[0] == "usb":
            return identity.observe(path)
        return LANObservation(self.approval.binding,
                              (0,int(ipaddress.IPv4Address(self.endpoint[1])),self.endpoint[2]))

    def make_transport(self, path):
        if self.endpoint[0] == "usb":
            return ReadOnlyPort(exclusive_serial(path))
        from rfid_logger_continuous import TcpPort
        return ReadOnlyPort(TcpPort(*self.endpoint[1:]))

    def verify_fd(self, path, port, observation, binding):
        if self.endpoint[0] == "usb":
            identity.verify_open(path,port,observation,binding)
        else:
            verify_socket(port,self.endpoint,binding)

    def scan(self, observation, port):
        fd = None if port is None else port.fileno()
        if self.endpoint[0]=="usb":
            return scan_installed(self.endpoint[1],observation.node,fd)
        return scan_lan_installed(self.endpoint,observation.node,fd)


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action",choices=("register","release","recover-commission"))
    parser.add_argument("--config",required=True)
    parser.add_argument("--operator",required=True)
    parser.add_argument("--approver",required=True)
    parser.add_argument("--expected-flags",required=True,type=lambda x:int(x,0))
    parser.add_argument("--confirm",required=True,
                       help="REGISTER-CHECKED、RELEASE-CHECKED、RECOVER-COMMISSION-CHECKED")
    parser.add_argument("--prior-state-sha")
    parser.add_argument("--prior-pending-sha")
    args=parser.parse_args(argv)
    try:
        confirmations = {"register": "REGISTER-CHECKED", "release": "RELEASE-CHECKED",
                         "recover-commission": "RECOVER-COMMISSION-CHECKED"}
        require(os.geteuid()!=0 and args.confirm==confirmations[args.action],
                "明示管理承認なし/root運転禁止")
        require(state.valid_flags(args.expected_flags),"開始前設定承認値不正")
        verify_helper()
        legacy_clear()
        import rfid_launcher as launcher
        import rfid_logger_continuous as logger
        cfg=logger.parse_args(launcher.build_arguments(launcher.load_config(args.config)))
        if cfg.connection=="lan":
            require(cfg.local_ip,"LAN登録時は送信元IPを明示してください")
            ep=state.endpoint_lan(cfg.host,cfg.tcp_port,cfg.local_ip)
        else:
            ep=state.endpoint_usb(cfg.port)
        time=datetime.now(timezone.utc).isoformat(timespec="seconds")
        ident=uuid.uuid4().hex
        raw=state.canonical({"action":args.action,"endpoint":list(ep),"operator":args.operator,
                             "approver":args.approver,"expected_flags":args.expected_flags,
                             "confirmed":args.confirm,"approval_id":ident,"time":time,
                             "prior_state_sha":args.prior_state_sha,"prior_pending_sha":args.prior_pending_sha})
        if args.action=="register":
            require(args.prior_state_sha is None and args.prior_pending_sha is None,"初回登録に旧原本指定あり")
            if ep[0]=="usb":
                obs=identity.observe(ep[1])
                binding=identity.Binding(obs.vid,obs.pid,obs.serial_sha,obs.alias_sha,identity.sha256(raw))
            else:
                binding=LanBinding(ep[1],ep[3],identity.sha256(raw))
        else:
            require(identity.digest(args.prior_state_sha) and identity.digest(args.prior_pending_sha),"解除原本SHA指定不足")
            with lock.operation_lock() as root_fd:
                fd=root_fd if ep[0]=="usb" else state.open_lan_directory(root_fd)
                try:
                    old=state.read_record(fd)
                    require(old.endpoint==ep,"解除対象不一致")
                    binding=old.binding
                finally:
                    if fd!=root_fd:os.close(fd)
        approval=admin.Approval(ident,args.operator,args.approver,identity.sha256(raw),time,ep,binding,
                                args.expected_flags,args.prior_state_sha,args.prior_pending_sha)
        def verify(a,c,fd):
            # 承認情報を新規原本として保全。旧記録を上書きしない。
            state.exclusive_record(fd,"approval-"+a.approved_evidence_sha+".json",raw)
            return provider.provide(a,c,fd,raw,Adapter(a),emit=lambda x:print(x,flush=True))
        if args.action == "register":
            clean = admin._commission(approval, verify,
                                      preflight=lambda a: provider.preflight(a, Adapter(a)))
        elif args.action == "release":
            clean = admin._release(approval, verify)
        else:
            clean = admin._recover_commission(approval, verify)
        print("安全管理: CLEAN / 5ガード読取・監査保存・接続終了確認",flush=True)
        print("監査SHA256: "+clean.audit,flush=True)
        return 0
    except (Exception,KeyboardInterrupt) as exc:
        print("安全管理: HOLD（再試行・自動解除なし）: "+str(exc),file=sys.stderr,flush=True)
        return 1


if __name__=="__main__":
    sys.exit(main())
