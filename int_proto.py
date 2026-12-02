"""TT-INT 报文协议定义。"""

from scapy.fields import ByteField, FieldLenField, PacketListField
from scapy.layers.inet import IP
from scapy.layers.l2 import Ether
from scapy.packet import Packet, bind_layers


ETHERTYPE_IPV4 = 0x0800
ETHERTYPE_TT_INT = 0x88B5
PROTO_TCP = 0x06
PROTO_UDP = 0x11
MAX_INT_METADATA = 255


class IntMetadata(Packet):
    name = "IntMetadata"
    fields_desc = [
        ByteField("switch_id", 0),
        ByteField("hop_num", 0),
    ]

    def extract_padding(self, s):
        return b"", s


_metadata_field = PacketListField("metadata", [], IntMetadata, count_from=lambda p: p.count)
# 支持字段级列表上限的 Scapy 版本默认只解析 100 条。
if hasattr(_metadata_field, "max_count"):
    _metadata_field.max_count = MAX_INT_METADATA


class IntHeader(Packet):
    name = "IntHeader"
    fields_desc = [
        FieldLenField("count", 0, fmt="B", count_of="metadata"),
        ByteField("init_ttl", 0),
        _metadata_field,
    ]


class IntIPv4(IP):
    name = "TT-INT IPv4"

    def guess_payload_class(self, _payload):
        return IntHeader


bind_layers(Ether, IntIPv4, type=ETHERTYPE_TT_INT)
