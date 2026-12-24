"""LAN登録先の照合。IP/ROMは物理的な製造個体の証明ではない。

接続先と送信元を固定し、同一Pi内の競合を照会する。
別PCからのアクセスを排除する責任は設置管理者に残る。
"""
import ipaddress
import socket
from dataclasses import dataclass
from rfid_operation_lock import SafetyError
from rfid_usb_identity import digest


def ipv4(value):
    try:
        if type(value) is not str or str(ipaddress.IPv4Address(value)) != value:
            raise ValueError()
        ip = ipaddress.IPv4Address(value)
        if ip.is_unspecified or ip.is_multicast or ip.is_loopback or value == '255.255.255.255':
            raise ValueError()
        return value
    except ValueError as exc:
        raise SafetyError("LAN IPv4接続先不正") from exc


@dataclass(frozen=True)
class LanBinding:
    peer: str
    source: str
    physical_sha: str  # 管理者確認記録のハッシュ。製造番号とは異なる。

    def validate(self):
        ipv4(self.peer)
        ipv4(self.source)
        if self.peer == self.source or not digest(self.physical_sha):
            raise SafetyError("LAN登録情報不正")
        return self


def canonical_peer(host, port):
    """既存のホスト名指定も許容。ただし複数候補・IPv6は未評価のため拒否。"""
    try:
        return ipv4(host)
    except SafetyError:
        addresses = {x[4][0] for x in socket.getaddrinfo(host, port, socket.AF_INET, socket.SOCK_STREAM)}
        if len(addresses) != 1:
            raise SafetyError("LANホスト名解決が一意でない")
        return ipv4(addresses.pop())


def verify_socket(port, endpoint, binding):
    """接続後の実ソケットと登録済み接続先を確認。設定変更はしない。"""
    binding.validate()
    sock = port.sock
    if (sock is None or sock.fileno() < 0 or sock.family != socket.AF_INET
            or sock.getpeername() != (binding.peer, endpoint[2])
            or sock.getsockname()[0] != binding.source):
        raise SafetyError("LAN接続先・送信元不一致")
    return sock.fileno()
