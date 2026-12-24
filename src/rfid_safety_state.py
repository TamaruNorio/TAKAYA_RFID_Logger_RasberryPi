"""永続状態管理の実装候補。RFID通信・自動復旧・初期化は行わない。"""
import json
import re
import os
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from dataclasses import asdict, dataclass, replace
from typing import Optional, Union
from rfid_operation_lock import SafetyError, check_regular, operation_lock
from rfid_usb_identity import Binding, digest, sha256
import rfid_usb_identity as usb_identity
from rfid_lan_identity import LanBinding, ipv4, canonical_peer

STATE = "safety.json"
PENDING = "session.pending"
MAX_BYTES = 4096
MAX_AUDIT = 16384
MAX_CHAIN = 4096
PHASES = {"CLEAN", "CHECKING", "PREPARED", "HOLD"}


def endpoint_usb(port):
    """承認済み接続先との比較用。USB個体識別を保証しない。"""
    return ("usb", port, 0, "")


def endpoint_lan(host, port, local_ip):
    """承認済み接続先との比較用。LAN個体識別を保証しない。"""
    return ("lan", canonical_peer(host, port), port, ipv4(local_ip) if local_ip else "")


@dataclass(frozen=True)
class Record:
    phase: str
    endpoint: tuple
    session: str
    flags: Optional[int]
    kind: str
    binding: Union[Binding, LanBinding]
    audit: Optional[str]

    def encode(self):
        return (json.dumps({
            "schema": 2, "phase": self.phase, "endpoint": list(self.endpoint),
            "session": self.session, "flags": self.flags, "kind": self.kind,
            "binding": asdict(self.binding), "audit": self.audit,
        }, ensure_ascii=False, sort_keys=True) + "\n").encode("utf-8")


def unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise SafetyError("状態記録に重複フィールドあり")
        result[key] = value
    return result


def valid_session(value):
    return type(value) is str and re.fullmatch(r"[0-9a-f]{32}", value) is not None


def valid_utc(value):
    if type(value) is not str or not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\+00:00", value):
        return False
    try:
        return datetime.fromisoformat(value).utcoffset() == timezone.utc.utcoffset(None)
    except ValueError:
        return False


def valid_flags(value):
    return type(value) is int and 0 <= value <= 255 and value & 0x03 == 0 and value & 0xCC == 0x0C


def binding_from(endpoint, fields):
    return (Binding if endpoint[0] == "usb" else LanBinding)(**fields).validate()


def rom_for(endpoint):
    return "1053MLT00" if endpoint[0] == "usb" else "1050MLT00"


def decode(raw):
    """不明・破損・型不正を許可しない。"""
    if len(raw) > MAX_BYTES:
        raise SafetyError("状態記録のサイズ異常")
    try:
        obj = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_pairs)
        if type(obj) is not dict or set(obj) != {
                "schema", "phase", "endpoint", "session", "flags", "kind", "binding", "audit"}:
            raise ValueError("フィールド異常")
        if type(obj["schema"]) is not int or obj["schema"] != 2:
            raise ValueError("未対応の記録版")
        if obj["phase"] not in PHASES:
            raise ValueError("状態異常")
        ep = obj["endpoint"]
        if (type(ep) is not list or len(ep) != 4 or ep[0] not in ("usb", "lan")
                or type(ep[1]) is not str or not ep[1] or len(ep[1]) > 512
                or type(ep[2]) is not int or type(ep[3]) is not str):
            raise ValueError("接続先情報異常")
        if ep[0] == "usb":
            if (ep[2] != 0 or ep[3] != "" or not (
                    re.fullmatch(r"/dev/ttyUSB[0-9]+", ep[1])
                    or re.fullmatch(r"/dev/serial/by-id/[^/]+", ep[1]))):
                raise ValueError("USB接続先情報異常")
        else:
            ipv4(ep[1]); ipv4(ep[3])
            if not 1 <= ep[2] <= 65535:
                raise ValueError("LANポート異常")
        if not valid_session(obj["session"]):
            raise ValueError("セッション異常")
        flags, phase, kind = obj["flags"], obj["phase"], obj["kind"]
        if kind not in ("commissioned", "continuous", "command"):
            raise ValueError("運転種別異常")
        if flags is not None and not valid_flags(flags):
            raise ValueError("復帰設定値異常")
        valid = (
            (phase == "CLEAN" and ((kind == "commissioned" and flags is None)
                                   or (kind in ("continuous", "command") and valid_flags(flags))))
            or (phase == "CHECKING" and kind in ("command", "continuous") and flags is None)
            or (phase == "PREPARED" and kind == "continuous" and valid_flags(flags))
            or (phase == "HOLD" and (flags is None or kind == "continuous"))
        )
        if not valid:
            raise ValueError("状態・運転種別・設定値の組み合わせ異常")
        binding = binding_from(ep, obj["binding"])
        if ep[0] == "lan" and (binding.peer, binding.source) != (ep[1], ep[3]):
            raise ValueError("LAN登録先不一致")
        audit = obj["audit"]
        if audit is None:
            if phase != "HOLD" or kind != "commissioned" or flags is not None:
                raise ValueError("監査参照なし")
        elif not digest(audit):
            raise ValueError("監査参照異常")
        return Record(phase, tuple(ep), obj["session"], flags, kind, binding, audit)
    except (ValueError, TypeError) as exc:
        raise SafetyError("安全状態記録不正") from exc


def read_bytes(directory_fd, name, limit=MAX_BYTES):
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
                 dir_fd=directory_fd)
    with os.fdopen(fd, "rb") as stream:
        check_regular(stream.fileno(), directory_fd, name)
        before = os.fstat(stream.fileno())
        raw = stream.read(limit + 1)
        after = os.fstat(stream.fileno())
        if (len(raw) > limit or len(raw) != before.st_size
                or (before.st_mtime_ns, before.st_ctime_ns, before.st_size)
                != (after.st_mtime_ns, after.st_ctime_ns, after.st_size)):
            raise SafetyError("記録読み取り中の変化/サイズ異常: " + name)
        check_regular(stream.fileno(), directory_fd, name)
        return raw


def read_record(directory_fd):
    return decode(read_bytes(directory_fd, STATE))


def canonical(obj):
    return (json.dumps(obj, ensure_ascii=False, sort_keys=True, allow_nan=False)
            + "\n").encode("utf-8")


def exclusive_record(directory_fd, name, payload):
    """証跡を新規作成・同期する。既存ファイルは上書きしない。"""
    fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                 0o600, dir_fd=directory_fd)
    with os.fdopen(fd, "wb") as stream:
        stream.write(payload)
        stream.flush()
        os.fsync(stream.fileno())
    os.fsync(directory_fd)


def clean_fields(record):
    obj = json.loads(record.encode())
    del obj["audit"]
    return obj


def verify_original_commission_approval(directory_fd, old, expected_flags):
    """初回HOLDで監査が存在しない場合、旧登録承認の不変原本を検査する。"""
    if (old.phase != "HOLD" or old.kind != "commissioned"
            or old.audit is not None or old.flags is not None):
        raise SafetyError("初回登録由来のHOLDではない")
    original_sha = old.binding.physical_sha
    if not digest(original_sha):
        raise SafetyError("旧承認識別子不正")
    raw = read_bytes(directory_fd, "approval-" + original_sha + ".json", MAX_AUDIT)
    if sha256(raw) != original_sha:
        raise SafetyError("旧初回登録承認のSHA256不一致")
    try:
        obj = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_pairs)
        if (type(obj) is not dict or set(obj) != {
                "action", "endpoint", "operator", "approver", "expected_flags",
                "confirmed", "approval_id", "time", "prior_state_sha", "prior_pending_sha"}
                or canonical(obj) != raw or obj["action"] != "register"
                or obj["confirmed"] != "REGISTER-CHECKED"
                or obj["endpoint"] != list(old.endpoint)
                or not valid_session(obj["approval_id"])
                or not valid_utc(obj["time"])
                or not all(type(obj[k]) is str and obj[k] and len(obj[k]) <= 128
                           and obj[k] == obj[k].strip()
                           and not any(ord(c) < 32 or ord(c) == 127 for c in obj[k])
                           for k in ("operator", "approver"))
                or not valid_flags(obj["expected_flags"])
                or obj["expected_flags"] != expected_flags
                or obj["prior_state_sha"] is not None
                or obj["prior_pending_sha"] is not None):
            raise ValueError("旧登録承認の項目・設定・対象が不一致")
    except (ValueError, TypeError, KeyError) as exc:
        raise SafetyError("旧初回登録承認原本が不正") from exc
    return original_sha


def load_audit(directory_fd, key):
    if not digest(key):
        raise SafetyError("監査参照異常")
    raw = read_bytes(directory_fd, "audit-" + key + ".json", MAX_AUDIT)
    if sha256(raw) != key:
        raise SafetyError("監査ハッシュ不一致")
    try:
        obj = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_pairs)
        if (type(obj) is not dict or set(obj) != {
                "event", "clean", "previous", "evidence", "completed_at_utc"}
                or obj["event"] not in ("commission", "release", "normal", "recover_commission")
                or not valid_utc(obj["completed_at_utc"])
                or type(obj["evidence"]) is not dict
                or (obj["previous"] is not None and not digest(obj["previous"]))):
            raise ValueError("監査形式異常")
        clean = decode(canonical(dict(obj["clean"], audit=key)))
        if (clean.phase != "CLEAN"
                or (obj["event"] in ("commission", "recover_commission"))
                   != (obj["previous"] is None)):
            raise ValueError("監査遷移異常")
    except (ValueError, TypeError) as exc:
        raise SafetyError("監査記録不正") from exc
    evidence = obj["evidence"]
    if obj["event"] == "normal":
        if (set(evidence) != {"restored", "prior_state_sha"}
                or evidence["restored"] is not True or not digest(evidence["prior_state_sha"])
                or clean.kind not in ("continuous", "command")):
            raise SafetyError("正常完了監査不正")
    else:
        expected = {"approval", "proof"}
        if obj["event"] == "release":
            expected |= {"prior_state", "prior_pending"}
        elif obj["event"] == "recover_commission":
            expected |= {"prior_state", "prior_pending", "prior_approval_sha"}
        if set(evidence) != expected:
            raise SafetyError("管理監査フィールド異常")
        approval, proof = evidence["approval"], evidence["proof"]
        if (type(approval) is not dict or type(proof) is not dict
                or set(approval) != {"approval_id", "operator", "approver", "approved_evidence_sha", "approved_at_utc",
                                     "endpoint", "binding", "expected_flags", "prior_state_sha", "prior_pending_sha"}
                or set(proof) != {"challenge", "endpoint", "binding", "rom", "flags",
                                   "guards", "read_evidence_sha", "closed", "residual_clear"}
                or not valid_session(approval["approval_id"]) or not valid_utc(approval["approved_at_utc"])
                or not all(type(approval[x]) is str and approval[x] for x in ("operator", "approver"))
                or not digest(approval["approved_evidence_sha"]) or not digest(proof["read_evidence_sha"])
                or proof["challenge"] != clean.session
                or approval["endpoint"] != list(clean.endpoint) or proof["endpoint"] != list(clean.endpoint)
                or approval["binding"] != asdict(clean.binding) or proof["binding"] != asdict(clean.binding)
                or proof["rom"] != rom_for(clean.endpoint) or proof["guards"] != ["90", "00", "09", "76", "79"]
                or not valid_flags(approval["expected_flags"]) or not valid_flags(proof["flags"])
                or proof["flags"] != approval["expected_flags"]
                or proof["closed"] is not True or proof["residual_clear"] is not True
                or clean.kind != "commissioned"):
            raise SafetyError("管理監査確認根拠不正")
        if obj["event"] == "commission":
            if approval["prior_state_sha"] is not None or approval["prior_pending_sha"] is not None:
                raise SafetyError("初期監査の旧状態不正")
        else:
            try:
                old_raw = evidence["prior_state"].encode("utf-8")
                pending = evidence["prior_pending"].encode("ascii")
                old = decode(old_raw)
                if (sha256(old_raw) != approval["prior_state_sha"]
                        or sha256(pending) != approval["prior_pending_sha"]
                        or pending != (old.session + "\n").encode("ascii")
                        or old.audit != obj["previous"] or old.endpoint != clean.endpoint
                        or old.binding != clean.binding
                        or (old.flags is not None and old.flags != approval["expected_flags"])):
                    raise ValueError("旧記録不一致")
                if obj["event"] == "recover_commission":
                    if (old.phase != "HOLD" or old.kind != "commissioned"
                            or old.audit is not None or old.flags is not None
                            or evidence["prior_approval_sha"] != old.binding.physical_sha
                            or verify_original_commission_approval(
                                directory_fd, old, approval["expected_flags"])
                               != evidence["prior_approval_sha"]):
                        raise ValueError("初回登録復旧の旧承認・HOLD不一致")
            except (ValueError, AttributeError, TypeError, KeyError) as exc:
                raise SafetyError("管理監査旧記録不正") from exc
        # R3候補の追加条件: 管理監査に対応する新規読取原本も必須。
        # 旧R2のハッシュ文字列だけの監査を暗黙移行しない。
        from rfid_safety_admin import Approval, Proof
        from rfid_safety_provider import verify_saved
        try:
            # schema1の既存USB監査は承認原本ファイル非必須。旧互換性を維持する。
            # 新設復旧イベントだけは、実際の管理承認アクションを必ず照合する。
            if obj["event"] == "recover_commission":
                approval_raw = read_bytes(directory_fd,
                    "approval-" + approval["approved_evidence_sha"] + ".json", MAX_AUDIT)
                action = json.loads(approval_raw.decode("utf-8"),
                                    object_pairs_hook=unique_pairs).get("action")
                if action != "recover-commission":
                    raise SafetyError("初回登録復旧の管理承認アクション不一致")
            a = Approval(**dict(approval, endpoint=tuple(approval["endpoint"]),
                                binding=binding_from(clean.endpoint, approval["binding"]))).validate()
            p = Proof(**dict(proof, endpoint=tuple(proof["endpoint"]),
                            binding=binding_from(clean.endpoint, proof["binding"]), guards=tuple(proof["guards"])))
            verify_saved(directory_fd, a, p)
        except (OSError, ValueError, TypeError, KeyError) as exc:
            raise SafetyError("管理監査の新規読取原本不正/欠落") from exc
    return obj, clean


def verify_audit(directory_fd, record):
    """最新監査の状態整合と、登録時までのハッシュ連鎖を検証する。"""
    key = record.audit
    seen = set()
    first = True
    child = None
    while key is not None:
        if key in seen or len(seen) >= MAX_CHAIN:
            raise SafetyError("監査連鎖異常/上限到達")
        seen.add(key)
        obj, clean = load_audit(directory_fd, key)
        if clean.endpoint != record.endpoint or clean.binding != record.binding:
            raise SafetyError("監査USB登録情報不一致")
        if child is not None and child["event"] == "normal" and child["evidence"]["prior_state_sha"] != sha256(clean.encode()):
            raise SafetyError("前回正常状態の監査連鎖不一致")
        if first and record.phase == "CLEAN" and clean != record:
            raise SafetyError("CLEANと監査記録不一致")
        first = False
        child = obj
        key = obj["previous"]
    if first:
        raise SafetyError("監査記録なし")
    return len(seen)


def audit_clean(directory_fd, target, event, previous, evidence):
    """CLEANを確定する前に、同じ内容の監査原本を永続化する。"""
    if target.phase != "CLEAN":
        raise SafetyError("監査対象状態異常")
    payload = canonical({"event": event, "clean": clean_fields(target),
                         "previous": previous, "evidence": evidence,
                         "completed_at_utc": datetime.now(timezone.utc).isoformat(timespec="seconds")})
    if len(payload) > MAX_AUDIT:
        raise SafetyError("監査記録サイズ異常")
    key = sha256(payload)
    result = replace(target, audit=key)
    decode(result.encode())
    exclusive_record(directory_fd, "audit-" + key + ".json", payload)
    verify_audit(directory_fd, result)
    return result


def write_record(directory_fd, record):
    """原子的置換。同期に失敗した場合は成功を返さない。"""
    payload = record.encode()
    decode(payload)
    name = ".safety-" + uuid.uuid4().hex + ".pending"
    fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                 0o600, dir_fd=directory_fd)
    with os.fdopen(fd, "wb") as stream:
        stream.write(payload)
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(name, STATE, src_dir_fd=directory_fd, dst_dir_fd=directory_fd)
    os.fsync(directory_fd)


def assert_no_pending(directory_fd):
    """途中終了の証拠は自動削除しない。"""
    names = os.listdir(directory_fd)
    if PENDING in names or any(n.startswith(".safety-") for n in names):
        raise SafetyError("未完了の安全記録があります。人による確認が必要です")


def create_pending(directory_fd, session):
    if not valid_session(session):
        raise SafetyError("未完了印セッション異常")
    exclusive_record(directory_fd, PENDING, (session + "\n").encode("ascii"))


def clear_pending(directory_fd, session):
    """監査済みCLEAN保存後のみ現在の未完了印を解除する。"""
    # 異常解除では旧セッションの印を保持したままCLEANを保存する。
    if read_bytes(directory_fd, PENDING) != (session + "\n").encode("ascii"):
        raise SafetyError("未完了印の内容不一致")
    os.unlink(PENDING, dir_fd=directory_fd)
    try:
        os.fsync(directory_fd)
    except OSError as exc:
        try:
            create_pending(directory_fd, session)
        except OSError as marker_exc:
            raise SafetyError("終了同期失敗・停止印保存も失敗") from marker_exc
        raise SafetyError("終了同期失敗・再運転禁止") from exc


class Session:
    """運転中はメモリーで遷移。RF動作中の追加ディスク同期を避ける。"""
    def __init__(self, directory_fd, record, observation, registered_flags):
        self._fd = directory_fd
        self._record = record
        self._observation = observation
        self._registered_flags = registered_flags
        self._verified = False
        self._active = False
        self._complete = False

    def usb_parameters(self):
        """登録・排他中のUSB運転経路情報を取得する。"""
        if self._record.phase != "CHECKING" or self._verified or self._record.endpoint[0] != "usb":
            raise SafetyError("USB接続許可状態異常")
        return (self._record.endpoint[1], self._observation, self._record.binding, self._registered_flags)

    def lan_parameters(self):
        if self._record.phase != "CHECKING" or self._verified or self._record.endpoint[0] != "lan":
            raise SafetyError("LAN接続許可状態異常")
        return self._record.endpoint, self._record.binding, self._registered_flags

    def verify_transport(self, port):
        if self._verified or self._record.phase != "CHECKING":
            raise SafetyError("USB照合状態異常")
        if self._record.endpoint[0] == "usb":
            usb_identity.verify_open(self._record.endpoint[1], port, self._observation, self._record.binding)
        else:
            from rfid_lan_identity import verify_socket
            verify_socket(port, self._record.endpoint, self._record.binding)
        self._verified = True

    def prepare(self, flags):
        if not self._verified or self._record.kind != "continuous" or self._record.phase != "CHECKING":
            raise SafetyError("開始前記録の状態異常")
        if not valid_flags(flags) or flags != self._registered_flags:
            raise SafetyError("開始前設定・登録監査不一致")
        target = replace(self._record, phase="PREPARED", flags=flags)
        write_record(self._fd, target)
        self._record = target

    def active(self):
        expected = "PREPARED" if self._record.kind == "continuous" else "CHECKING"
        if not self._verified or self._active or self._record.phase != expected:
            raise SafetyError("運転開始状態異常")
        self._active = True

    def finish(self, *, restored=False):
        if not self._active or self._complete:
            raise SafetyError("運転完了状態異常")
        if self._record.kind == "continuous" and restored is not True:
            raise SafetyError("復帰確認なし")
        if self._record.kind == "command":
            self._record = replace(self._record, flags=self._registered_flags)
        self._complete = True


def open_lan_directory(root_fd):
    fd = os.open("lan", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=root_fd)
    import stat
    info = os.fstat(fd)
    if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
        os.close(fd)
        raise SafetyError("LAN状態ディレクトリ権限異常")
    return fd


def checked_clean(fd):
    assert_no_pending(fd)
    record = read_record(fd)
    if record.phase != "CLEAN":
        raise SafetyError("安全状態未確認: " + record.phase)
    if verify_audit(fd, record) >= MAX_CHAIN:
        raise SafetyError("監査連鎖上限: 個別レビューが必要")
    return record


def registered_records(root_fd):
    """片方のHOLD/破損は他方も停止。未登録だけは区別する。"""
    names = set(os.listdir(root_fd))
    usb_names = names - {"operation.lock", "lan"}
    usb = checked_clean(root_fd) if usb_names else None
    if usb is not None and usb.endpoint[0] != "usb":
        raise SafetyError("USB状態格納先異常")
    lan = None
    if "lan" in names:
        fd = open_lan_directory(root_fd)
        try:
            lan = checked_clean(fd)
            if lan.endpoint[0] != "lan":
                raise SafetyError("LAN状態格納先異常")
        finally:
            os.close(fd)
    return usb, lan


@contextmanager
def operation(endpoint, kind):
    """両接続の共通ロックを接続前から閉鎖・監査保存後まで保持。"""
    if kind not in ("continuous", "command") or endpoint[0] not in ("usb", "lan") or (
            endpoint[0] == "lan" and kind != "continuous"):
        raise SafetyError("対象外の運転")
    with operation_lock() as root_fd:
        usb, lan = registered_records(root_fd)
        record = usb if endpoint[0] == "usb" else lan
        if record is None:
            raise SafetyError("接続先未登録: 明示的な初回安全登録が必要")
        # 旧LAN設定で送信元を省略した場合も登録済み送信元へ固定する。
        if endpoint[0] == "lan" and endpoint[3] == "":
            endpoint = (*endpoint[:3], record.endpoint[3])
        if record.endpoint != endpoint:
            raise SafetyError("承認済み接続先との不一致")
        fd = root_fd if endpoint[0] == "usb" else open_lan_directory(root_fd)
        try:
            registered_flags = record.flags
            if registered_flags is None:
                audit, _ = load_audit(fd, record.audit)
                registered_flags = audit["evidence"]["proof"]["flags"]
            if not valid_flags(registered_flags):
                raise SafetyError("登録元設定不正")
            observation = None
            if endpoint[0] == "usb":
                observation = usb_identity.observe(endpoint[1])
                if not observation.matches(record.binding):
                    raise SafetyError("USB登録情報不一致")
            os.fsync(fd)
            session_id = uuid.uuid4().hex
            create_pending(fd, session_id)
            active = replace(record, phase="CHECKING", kind=kind,
                             session=session_id, flags=None)
            write_record(fd, active)
            session = Session(fd, active, observation, registered_flags)
            yield session
            if session._complete:
                target = replace(session._record, phase="CLEAN")
                target = audit_clean(fd, target, "normal", record.audit,
                                     {"restored": True, "prior_state_sha": sha256(record.encode())})
                write_record(fd, target)
                clear_pending(fd, session_id)
        finally:
            if fd != root_fd:
                os.close(fd)
