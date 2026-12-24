"""既存TcpPortに登録・排他・送信許可列を追加する。通信実装は共有する。"""
import ipaddress
import os
from rfid_safe_usb_transport import SafeUSBTransport, frames_for, scan_lan_installed, require, legacy_clear
from rfid_lan_identity import verify_socket
import rfid_safety_provider as provider


class SafeLANTransport(SafeUSBTransport):
    """USBと同じ許可TX列・静穏確認・停止経路。LAN固有の接続先照合を追加。"""
    def __init__(self, safety, factory, scanner=None):
        endpoint, binding, flags = safety.lan_parameters()
        self.endpoint = endpoint
        self.binding = binding
        self.flags = flags
        self.expected_rom = b"1050MLT00"
        self.node = (0, int(ipaddress.IPv4Address(endpoint[1])), endpoint[2])
        self.scanner = scan_lan_installed if scanner is None else scanner
        self.factory = factory
        self.frames = frames_for(flags)
        self.index = 0
        self.driver = None
        self.opened = False
        self.command = False

    @property
    def sock(self):
        return self.driver.sock

    def _scan(self, fd):
        receipt = self.scanner(self.endpoint, self.node, fd)
        require(type(receipt) is provider.ScanReceipt and receipt.node == self.node
                and receipt.own_fd == fd and type(receipt.visible_pids) is int
                and receipt.visible_pids > 0, 'LAN占有照会不成立')

    def __enter__(self):
        require(not self.opened and os.geteuid() != 0, 'LAN再接続/root運転禁止')
        self.opened = True
        legacy_clear()
        self._scan(None)
        self.driver = self.factory(self.endpoint[1], self.endpoint[2], self.endpoint[3])
        try:
            require(not self.driver.is_open, '生成時LAN接続禁止')
            self.driver.open()
            verify_socket(self, self.endpoint, self.binding)
            self._scan(self.fileno())
            return self
        except BaseException:
            self.driver.close()
            raise

    def __exit__(self, *_):
        self.driver.close()
        require(not self.driver.is_open, 'LANクローズ異常')
        self._scan(None)

    def verify_before_write(self):
        legacy_clear()
        verify_socket(self, self.endpoint, self.binding)
        self._scan(self.fileno())
