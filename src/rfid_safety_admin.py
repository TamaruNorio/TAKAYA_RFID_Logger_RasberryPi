"""初期登録・異常解除のトランザクション候補。

実機用アダプターは未承認・未実装。通常呼出しでは状態を作成しない。
隔離候補では新規通信原本を検査する。
模擬試験でのみプロバイダーを置換する。RFIDへの送信機能は含まない。
"""
import os
import stat
import uuid
from dataclasses import asdict, dataclass
from typing import Optional, Union

import rfid_operation_lock as lock
import rfid_safety_state as state
from rfid_operation_lock import SafetyError
from rfid_usb_identity import Binding, digest, sha256
from rfid_lan_identity import LanBinding

GUARDS = ("90", "00", "09", "76", "79")


@dataclass(frozen=True)
class Approval:
    approval_id: str
    operator: str
    approver: str
    approved_evidence_sha: str
    approved_at_utc: str
    endpoint: tuple
    binding: Union[Binding, LanBinding]
    expected_flags: int
    prior_state_sha: Optional[str] = None
    prior_pending_sha: Optional[str] = None

    def validate(self):
        if (not state.valid_session(self.approval_id)
                or not all(type(x) is str and 0 < len(x) <= 128
                           and x == x.strip() and not any(ord(c) < 32 or ord(c) == 127 for c in x)
                           for x in (self.operator, self.approver))
                or not digest(self.approved_evidence_sha) or not state.valid_utc(self.approved_at_utc)
                or not state.valid_flags(self.expected_flags)):
            raise SafetyError("管理承認情報不正")
        self.binding.validate()
        state.decode(state.Record("HOLD", self.endpoint, self.approval_id, None,
                                  "commissioned", self.binding, None).encode())
        return self


@dataclass(frozen=True)
class Proof:
    """承認された確認プロバイダーが当該処理内で返す確認結果。"""
    challenge: str
    endpoint: tuple
    binding: Union[Binding, LanBinding]
    rom: str
    flags: int
    guards: tuple
    read_evidence_sha: str
    closed: bool
    residual_clear: bool


def _provider_available():
    """実機確認機能の承認・実装が完了するまでは必ずFalse。"""
    return False


def _verify_device(approval, challenge, directory_fd):
    raise SafetyError("実機確認プロバイダー未承認・未実装")


def _require_provider():
    if not _provider_available():
        raise SafetyError("管理操作禁止: 実機確認プロバイダー未承認・未実装")


def _proof(approval, challenge, directory_fd, verifier=None):
    result = (verifier if verifier is not None else _verify_device)(approval, challenge, directory_fd)
    if (type(result) is not Proof
            or result.challenge != challenge
            or result.endpoint != approval.endpoint or result.binding != approval.binding
            or result.rom != state.rom_for(approval.endpoint) or result.guards != GUARDS
            or not state.valid_flags(result.flags) or result.flags != approval.expected_flags
            or not digest(result.read_evidence_sha)
            or result.closed is not True or result.residual_clear is not True):
        raise SafetyError("機器確認根拠不正/不足")
    # 必ず新規の通信原本を再確認。ハッシュ文字列だけのProofでは許可しない。
    from rfid_safety_provider import verify_saved
    verify_saved(directory_fd, approval, result)
    return result


def _initialize_directory():
    """固定パスを初回だけ作成。途中失敗時は残して通常運転を禁止する。"""
    directory = lock.safety_directory()
    parent_fd = os.open(directory.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(parent_fd)
        if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) & 0o022:
            raise SafetyError("安全管理の親ディレクトリ権限異常")
        os.mkdir(directory.name, mode=0o700, dir_fd=parent_fd)
        os.fsync(parent_fd)
        child_fd = os.open(directory.name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                           dir_fd=parent_fd)
        try:
            if stat.S_IMODE(os.fstat(child_fd).st_mode) != 0o700:
                raise SafetyError("新規安全管理ディレクトリ権限異常")
            state.exclusive_record(child_fd, "operation.lock", b"")
        finally:
            os.close(child_fd)
    finally:
        os.close(parent_fd)


def commission(approval):
    """初回管理専用。既存ディレクトリには手を加えない。"""
    _require_provider()
    return _commission(approval, _verify_device)


def _commission(approval, verifier, preflight=None):
    """明示管理入口専用。既登録の別接続は変更せず、共通ロックは共有。"""
    approval.validate()
    if approval.prior_state_sha is not None or approval.prior_pending_sha is not None:
        raise SafetyError("初期登録に旧状態指定あり")
    if not os.path.lexists(lock.safety_directory()):
        _initialize_directory()
    with lock.operation_lock() as root_fd:
        usb, lan = state.registered_records(root_fd)
        if approval.endpoint[0] == "usb":
            if usb is not None:
                raise SafetyError("USB登録済み")
            # HOLD/未完了印を書き込む前にOS占有を確認する。非通信、再試行なし。
            if preflight is not None:
                preflight(approval)
            fd = root_fd
        else:
            if lan is not None:
                raise SafetyError("LAN登録済み")
            if preflight is not None:
                preflight(approval)
            os.mkdir("lan", mode=0o700, dir_fd=root_fd)
            os.fsync(root_fd)
            fd = state.open_lan_directory(root_fd)
        try:
            return _commission_locked(approval, verifier, fd)
        finally:
            if fd != root_fd:
                os.close(fd)


def _commission_locked(approval, verifier, fd):
    challenge = uuid.uuid4().hex
    hold = state.Record("HOLD", approval.endpoint, challenge, None,
                        "commissioned", approval.binding, None)
    state.create_pending(fd, challenge)
    state.write_record(fd, hold)
    proof = _proof(approval, challenge, fd, verifier)
    if (state.read_bytes(fd, state.STATE) != hold.encode()
            or state.read_bytes(fd, state.PENDING) != (challenge + "\n").encode("ascii")):
        raise SafetyError("初回確認中にHOLD/未完了印変化")
    clean = state.Record("CLEAN", approval.endpoint, challenge, None,
                         "commissioned", approval.binding, None)
    clean = state.audit_clean(fd, clean, "commission", None,
                              {"approval": asdict(approval), "proof": asdict(proof)})
    state.write_record(fd, clean)
    state.clear_pending(fd, challenge)
    return clean


def _recover_commission(approval, verifier):
    """初回登録に由来するHOLDだけを復旧する専用入口。通常releaseには流さない。

    新しい明示承認、旧状態2原本、旧登録承認、新しい固定5読取を必須とする。
    失敗した際は元HOLDと未完了印を保持し、自動再試行・削除しない。
    """
    approval.validate()
    if not digest(approval.prior_state_sha) or not digest(approval.prior_pending_sha):
        raise SafetyError("初回登録復旧の旧状態・未完了印SHA256指定不足")
    with lock.operation_lock() as root_fd:
        fd = root_fd if approval.endpoint[0] == "usb" else state.open_lan_directory(root_fd)
        try:
            return _recover_commission_locked(approval, verifier, fd)
        finally:
            if fd != root_fd:
                os.close(fd)


def _recover_commission_locked(approval, verifier, fd):
    raw = state.read_bytes(fd, state.STATE)
    pending = state.read_bytes(fd, state.PENDING)
    old = state.decode(raw)
    if (sha256(raw) != approval.prior_state_sha
            or sha256(pending) != approval.prior_pending_sha
            or old.phase != "HOLD" or old.kind != "commissioned"
            or old.audit is not None or old.flags is not None
            or pending != (old.session + "\n").encode("ascii")
            or old.endpoint != approval.endpoint or old.binding != approval.binding):
        raise SafetyError("初回登録復旧の対象・旧原本・セッション不一致")
    if any(name.startswith(".safety-") for name in os.listdir(fd)):
        raise SafetyError("途中保存ファイルあり: 個別レビューが必要")
    # 初回HOLDには監査ルートがない。旧登録の承認原本を別途厳密検証する。
    original_approval_sha = state.verify_original_commission_approval(
        fd, old, approval.expected_flags)
    challenge = uuid.uuid4().hex
    proof = _proof(approval, challenge, fd, verifier)
    if (state.read_bytes(fd, state.STATE) != raw
            or state.read_bytes(fd, state.PENDING) != pending):
        raise SafetyError("初回登録復旧中にHOLD原本が変化")
    state.verify_original_commission_approval(fd, old, approval.expected_flags)
    clean = state.Record("CLEAN", approval.endpoint, challenge, None,
                         "commissioned", approval.binding, None)
    clean = state.audit_clean(fd, clean, "recover_commission", None, {
        "approval": asdict(approval), "proof": asdict(proof),
        "prior_state": raw.decode("utf-8"), "prior_pending": pending.decode("ascii"),
        "prior_approval_sha": original_approval_sha})
    state.write_record(fd, clean)
    state.clear_pending(fd, old.session)
    return clean


def release(approval):
    _require_provider()
    return _release(approval, _verify_device)


def _release(approval, verifier):
    """明示承認済みの旧原本・読み取り証跡だけで解除する。"""
    approval.validate()
    if not digest(approval.prior_state_sha) or not digest(approval.prior_pending_sha):
        raise SafetyError("解除対象の原本ハッシュ指定なし")
    with lock.operation_lock() as root_fd:
        # 他方の異常は勝手に解除しない。対象だけを選択する。
        fd = root_fd if approval.endpoint[0]=="usb" else state.open_lan_directory(root_fd)
        try:
            return _release_locked(approval, verifier, fd)
        finally:
            if fd != root_fd:
                os.close(fd)


def _release_locked(approval, verifier, fd):
    raw = state.read_bytes(fd, state.STATE)
    pending = state.read_bytes(fd, state.PENDING)
    old = state.decode(raw)
    if (sha256(raw) != approval.prior_state_sha
            or sha256(pending) != approval.prior_pending_sha
            or pending != (old.session + "\n").encode("ascii")
            or old.binding != approval.binding or old.endpoint != approval.endpoint):
        raise SafetyError("解除対象の原本・接続先・未完了印不一致")
    prior_audit, prior_clean = state.load_audit(fd, old.audit)
    registered_flags = prior_clean.flags
    if registered_flags is None:
        registered_flags = prior_audit["evidence"]["proof"]["flags"]
    if (registered_flags != approval.expected_flags or
            (old.flags is not None and old.flags != approval.expected_flags)):
        raise SafetyError("保存済み元設定と承認値が不一致")
    if any(name.startswith(".safety-") for name in os.listdir(fd)):
        raise SafetyError("途中保存ファイルあり: 個別レビューが必要")
    if state.verify_audit(fd, old) >= state.MAX_CHAIN:
        raise SafetyError("監査連鎖上限: 個別レビューが必要")
    challenge = uuid.uuid4().hex
    proof = _proof(approval, challenge, fd, verifier)
    # 確認中に記録が変更されていないことを再確認する。
    if (state.read_bytes(fd, state.STATE) != raw
            or state.read_bytes(fd, state.PENDING) != pending):
        raise SafetyError("解除確認中に状態変化")
    clean = state.Record("CLEAN", approval.endpoint, challenge, None,
                         "commissioned", approval.binding, old.audit)
    clean = state.audit_clean(fd, clean, "release", old.audit, {
        "approval": asdict(approval), "proof": asdict(proof),
        "prior_state": raw.decode("utf-8"), "prior_pending": pending.decode("ascii")})
    state.write_record(fd, clean)
    state.clear_pending(fd, old.session)
    return clean
