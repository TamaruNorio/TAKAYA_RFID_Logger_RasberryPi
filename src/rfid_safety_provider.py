"""機器識別および設定状態確認に用いる読取プロバイダー。

通信処理を外部から受け取る構成とし、読取処理を分離する。
実機との接続および管理操作は、呼び出し側の安全条件に従う。
"""
import json
import time
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from typing import Optional

import rfid_safety_admin as admin
import rfid_safety_state as state
from rfid_operation_lock import SafetyError
from rfid_usb_identity import sha256
from continuous_inventory import build_frame, validate_frame, parse_mode_response, ResponseParser

# 承認済み実機診断と同じ固定フレーム。自動再送・設定書込み経路なし。
SEQUENCE = ((0x90,10,'02004f019003e50d'), (0x00,9,'02004f010003550d'),
            (0x09,2,'02004f0109035e0d'), (0x76,2,'02004f017603cb0d'),
            (0x79,2,'02004f017903ce0d'))


@dataclass(frozen=True)
class ScanReceipt:
    node: tuple
    own_fd: Optional[int]
    visible_pids: int


def require(condition, message):
    if not condition:
        raise SafetyError(message)


def check_approval(approval, approved_raw):
    """現物確認に基づく初回登録の対象を制限。古い証跡は事前根拠だけに使う。"""
    approval.validate()
    require(type(approved_raw) is bytes and sha256(approved_raw)==approval.approved_evidence_sha,
            '管理承認原本SHA256不一致')


def preflight(approval, adapter):
    """HOLD永続化前に占有状況を非通信で確認。開閉・送信・記録変更なし。"""
    observation = adapter.observe(approval.endpoint[1])
    require(observation.matches(approval.binding), "初回登録前の接続先識別不一致")
    scan(adapter, observation)
    require(adapter.observe(approval.endpoint[1]) == observation,
            "初回登録前の接続先変化")


def check_hold(fd, approval, challenge):
    """呼出し元が共通operation.lockを保持すること。状態・未完了印を都度再照合。"""
    require(state.valid_session(challenge),'challenge不正')
    if approval.prior_state_sha is None:
        expected=state.Record('HOLD',approval.endpoint,challenge,None,'commissioned',approval.binding,None)
        require(state.read_record(fd)==expected,'初回HOLDが不一致')
        require(state.read_bytes(fd,state.PENDING)==(challenge+'\n').encode('ascii'),'未完了印が不一致')
    else:
        require(sha256(state.read_bytes(fd,state.STATE))==approval.prior_state_sha
                and sha256(state.read_bytes(fd,state.PENDING))==approval.prior_pending_sha,
                '解除対象原本変化')


def verify_response(sub,length,rx,expected_flags, expected_rom=b"1053MLT00"):
    cmd,data=validate_frame(rx)
    require(cmd==0x30 and len(data)==length and data[0]==sub,'ACK/長さ/詳細番号異常')
    if sub==0x90: require(data[1:]==expected_rom,'ROM不一致')
    elif sub==0x00:
        mode=parse_mode_response(rx)
        require(mode.mode==0 and state.valid_flags(mode.flags) and mode.flags==expected_flags,
                '動作モード・承認flags不一致')
    elif sub==0x09:
        value=data[1]
        # valueは1バイト（0～255）。Python 3.9でも同じ偶数パリティ判定を行う。
        require(value&0x0E==0x04 and value&0x41==0x40 and bin(value).count("1")%2==0,
                'RFタグ動作モード/予約/固定/パリティ異常')
    else: require(data[1]==0,'通常モード不一致')


def quiet(port,parser,clock,sleep):
    end=clock()+0.3
    while True:
        require(not port.in_waiting and not parser.buffered_bytes,'残存・余分受信データあり')
        if clock()>=end: return
        sleep(0.01)


def scan(adapter,observation,port=None):
    expected_fd=None if port is None else port.fileno()
    receipt=adapter.scan(observation,port)
    require(type(receipt) is ScanReceipt and receipt.node==observation.node and
            receipt.own_fd==expected_fd and type(receipt.visible_pids) is int and receipt.visible_pids>0,
            '管理者OS占有・自FD照会不成立')
    return {'node':list(receipt.node),'own_fd':receipt.own_fd,'visible_pids':receipt.visible_pids}


def verify_saved(fd, approval, proof):
    """監査CLEANに進む前に新規通信原本を独立再検査。将来の監査連鎖にも必須。"""
    require(type(proof) is admin.Proof and state.valid_session(proof.challenge)
            and proof.endpoint==approval.endpoint and proof.binding==approval.binding
            and proof.rom==state.rom_for(approval.endpoint) and proof.flags==approval.expected_flags
            and proof.guards==admin.GUARDS and proof.closed is True and proof.residual_clear is True
            and type(proof.read_evidence_sha) is str and len(proof.read_evidence_sha)==64
            and all(c in '0123456789abcdef' for c in proof.read_evidence_sha),'proof不正')
    raw=state.read_bytes(fd,'read-'+proof.read_evidence_sha+'.json',state.MAX_AUDIT)
    require(sha256(raw)==proof.read_evidence_sha,'新規読取証跡SHA256不一致')
    obj=json.loads(raw.decode('utf-8'),object_pairs_hook=state.unique_pairs)
    require(type(obj) is dict and set(obj)=={'schema','challenge','approval','exchanges','scans','closed','residual_clear','completed_at_utc'}
            and type(obj['schema']) is int and obj['schema'] in (1,2) and obj['challenge']==proof.challenge
            and obj['approval']==json.loads(state.canonical(asdict(approval)))
            and obj['closed'] is True and obj['residual_clear'] is True
            and state.valid_utc(obj['completed_at_utc']) and state.canonical(obj)==raw,'新規証跡の対応不一致')
    # 既存USB schema1原本のみ互換。新規登録/解除は承認原本も必須。
    require(obj['schema']==2 or approval.endpoint[0]=='usb','LAN旧証跡形式禁止')
    if obj['schema']==2:
        approval_raw=state.read_bytes(fd,'approval-'+approval.approved_evidence_sha+'.json',state.MAX_AUDIT)
        require(sha256(approval_raw)==approval.approved_evidence_sha,'管理承認原本SHA256不一致')
        item=json.loads(approval_raw.decode('utf-8'),object_pairs_hook=state.unique_pairs)
        require(item.get('endpoint')==list(approval.endpoint)
                and item.get('approval_id')==approval.approval_id
                and item.get('expected_flags')==approval.expected_flags
                and item.get('operator')==approval.operator
                and item.get('approver')==approval.approver
                and item.get('time')==approval.approved_at_utc
                and item.get('prior_state_sha')==approval.prior_state_sha
                and item.get('prior_pending_sha')==approval.prior_pending_sha
                and item.get('confirmed') == {
                    'register': 'REGISTER-CHECKED',
                    'release': 'RELEASE-CHECKED',
                    'recover-commission': 'RECOVER-COMMISSION-CHECKED',
                }.get(item.get('action'))
                and (item.get('action') == 'register') == (approval.prior_state_sha is None),
                '管理承認原本と監査不一致')
    exchanges=obj['exchanges']
    require(type(exchanges) is list and len(exchanges)==5,'読取件数異常')
    for row,(sub,length,tx) in zip(exchanges,SEQUENCE):
        require(type(row) is dict and set(row)=={'tx','rx'} and row['tx']==tx and type(row['rx']) is str,'通信証跡形式異常')
        rx=bytes.fromhex(row['rx'])
        require(rx.hex()==row['rx'],'受信証跡非正規形式')
        verify_response(sub,length,rx,approval.expected_flags,state.rom_for(approval.endpoint).encode("ascii"))
    scans=obj['scans']
    require(type(scans) is list and len(scans)==8,'OS照会件数異常')
    for r in scans:
        require(type(r) is dict and set(r)=={'node','own_fd','visible_pids'} and type(r['node']) is list and len(r['node'])==3
                and all(type(x) is int and x>=0 for x in r['node']) and type(r['visible_pids']) is int and r['visible_pids']>0,
                'OS照会証跡形式異常')
    if approval.endpoint[0] == "lan":
        import ipaddress
        require(scans[0]['node'] == [0,int(ipaddress.IPv4Address(approval.endpoint[1])),approval.endpoint[2]],
                'LAN照会証跡接続先不一致')
    own=scans[1]['own_fd']
    require(type(own) is int and own>=0 and scans[0]['own_fd'] is None and scans[-1]['own_fd'] is None
            and all(type(r['own_fd']) is int and r['own_fd']==own for r in scans[1:7])
            and all(r['node']==scans[0]['node'] for r in scans),'OS照会証跡整合異常')
    return obj


def provide(approval, challenge, directory_fd, approved_raw, adapter, *, clock=time.monotonic, sleep=time.sleep, emit=lambda _:None):
    """コミッショニング中の新鮮な証跡を作る。CLEAN保存・未完了印解除は行わない。

    adapterはobserve、make_transport、verify_fd、scanを提供する。今回の評価は
    模擬アダプター限定。製品側の実機アダプター/呼出し口はまだ無効である。
    """
    check_approval(approval,approved_raw)
    check_hold(directory_fd,approval,challenge)
    observation=adapter.observe(approval.endpoint[1])
    require(observation.matches(approval.binding),'USB登録情報不一致')

    def identity(port=None):
        check_hold(directory_fd,approval,challenge)
        require(adapter.observe(approval.endpoint[1])==observation,'USB経路変化')
        if port is not None: adapter.verify_fd(approval.endpoint[1],port,observation,approval.binding)

    scans=[scan(adapter,observation)]
    identity()
    port=adapter.make_transport(approval.endpoint[1])
    require(port.is_open is False,'未オープンtransportでない')
    parser=ResponseParser(); exchanges=[]
    try:
        emit('TRANSPORT OPEN ATTEMPT')
        port.open()
        require(port.is_open is True,'USBオープン未成立')
        identity(port)
        scans.append(scan(adapter,observation,port))
        for sub,length,expected in SEQUENCE:
            identity(port)
            quiet(port,parser,clock,sleep)
            scans.append(scan(adapter,observation,port))
            identity(port)
            require(not port.in_waiting and not parser.buffered_bytes,'送信直前残存あり')
            tx=build_frame(0x4f,bytes((sub,)))
            require(tx.hex()==expected,'許可リスト不一致')
            emit('TX ATTEMPT '+tx.hex())
            require(port.write(tx)==len(tx),'送信長異常（再送禁止）')
            emit('TX COMPLETE '+tx.hex())
            end=clock()+3.0
            while True:
                require(clock()<end,'応答期限超過（再送禁止）')
                chunk=port.read(1)
                result=parser.append(chunk,int(clock()*1000))
                require(clock()<end and not result.diagnostics,'応答期限/解析異常')
                if result.frames:
                    require(len(result.frames)==1,'複数フレーム異常')
                    rx=result.frames[0];break
            emit('RX '+rx.hex())
            verify_response(sub,length,rx,approval.expected_flags,state.rom_for(approval.endpoint).encode("ascii"))
            quiet(port,parser,clock,sleep)
            identity(port)
            exchanges.append({'tx':tx.hex(),'rx':rx.hex()})
    finally:
        if port.is_open: port.close()
        require(port.is_open is False,'USBクローズ未成立')
    identity()
    scans.append(scan(adapter,observation))
    identity()
    payload=state.canonical({'schema':2,'challenge':challenge,'approval':asdict(approval),'exchanges':exchanges,
                             'scans':scans,'closed':True,'residual_clear':True,
                             'completed_at_utc':datetime.now(timezone.utc).isoformat(timespec='seconds')})
    require(len(payload)<=state.MAX_AUDIT,'新規証跡容量超過')
    digest=sha256(payload)
    state.exclusive_record(directory_fd,'read-'+digest+'.json',payload)
    result=admin.Proof(challenge,approval.endpoint,approval.binding,state.rom_for(approval.endpoint),approval.expected_flags,
                       admin.GUARDS,digest,True,True)
    verify_saved(directory_fd,approval,result)
    check_hold(directory_fd,approval,challenge)
    return result
