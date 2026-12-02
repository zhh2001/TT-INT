"""为 Source 上报的新流分配索引并安装流表项"""

from collections.abc import Sequence
from dataclasses import dataclass
from ipaddress import IPv4Address
from threading import Lock

from p4net.control import P4RuntimeClient
from p4net.control.exceptions import DuplicateEntryError
from scapy.layers.inet import IP
from scapy.layers.l2 import Ether

from int_proto import ETHERTYPE_IPV4, PROTO_TCP, PROTO_UDP

FLOW_DISCOVERY_SESSION = 101
FLOW_TABLE = "MyIngress.flow_id_table"
FLOW_ACTION = "MyIngress.set_flow_num"


@dataclass(frozen=True)
class FlowKey:
    src: str
    dst: str
    protocol: int

    def match(self) -> dict[str, int]:
        return {
            "hdr.ipv4.srcAddr": int(IPv4Address(self.src)),
            "hdr.ipv4.dstAddr": int(IPv4Address(self.dst)),
            "hdr.ipv4.protocol": self.protocol,
        }


@dataclass
class _Registration:
    flow_num: int
    installed: int = 0


class FlowRegistrar:
    def __init__(self, path: Sequence[P4RuntimeClient], capacity: int) -> None:
        # 先配置 Sink 与 Transit，最后让 Source 开始封装
        self._switches = tuple(reversed(path))
        self._capacity = capacity
        self._registrations: dict[FlowKey, _Registration] = {}
        self._lock = Lock()

    def register(self, key: FlowKey) -> int | None:
        with self._lock:
            registration = self._registrations.get(key)
            if registration is None:
                if len(self._registrations) >= self._capacity:
                    return None
                registration = _Registration(flow_num=len(self._registrations))
                self._registrations[key] = registration

            match = key.match()
            for client in self._switches[registration.installed:]:
                self._install_entry(client, match, registration.flow_num)
                registration.installed += 1
            return registration.flow_num

    @staticmethod
    def _install_entry(client: P4RuntimeClient, match: dict[str, int], flow_num: int) -> None:
        try:
            client.insert_table_entry(FLOW_TABLE, match, FLOW_ACTION, {"flow_num": flow_num})
        except DuplicateEntryError:
            # 上一次写入可能已生效，只是控制器未收到确认
            for entry in client.list_table_entries(FLOW_TABLE):
                if entry["action"] != FLOW_ACTION:
                    continue
                actual_match = {
                    field: int.from_bytes(value, "big")
                    for field, value in entry["match"].items()
                }
                actual_flow_num = int.from_bytes(entry["params"]["flow_num"], "big")
                if actual_match == match and actual_flow_num == flow_num:
                    return
            raise

    def handle_packet_in(self, payload: bytes, _metadata: dict[str, int]) -> None:
        frame = Ether(payload)
        ip = frame.getlayer(IP)
        if frame.type == ETHERTYPE_IPV4 and ip is not None and ip.proto in (PROTO_TCP, PROTO_UDP):
            self.register(FlowKey(ip.src, ip.dst, int(ip.proto)))
