"""通过 P4Runtime 接收 Sink 的遥测副本"""

from p4net.network import RunningSwitch
from scapy.layers.l2 import Ether

from controllers.mirroring import configure_cpu_mirror
from int_proto import IntHeader, IntIPv4

CLONE_SESSION = 105


def decode_report(payload: bytes) -> IntHeader:
    frame = Ether(payload)
    ip = frame.getlayer(IntIPv4)
    if ip is None:
        raise ValueError("Sink 上送的报文没有 INT 头")

    report = ip.getlayer(IntHeader)
    if report is None or report.count != len(report.metadata):
        raise ValueError("Sink 上送的 INT 元数据不完整")

    # 克隆保留 IPv4 头里的原长度，按实际收到的字节数检查截断位置
    report_length = 14 + ip.ihl * 4 + 2 + report.count * 2
    if len(payload) != report_length:
        raise ValueError(f"Sink 上送的报文长度应为 {report_length}，实际为 {len(payload)}")
    return report


def print_report(payload: bytes, _metadata: dict[str, int]) -> None:
    report = decode_report(payload)
    hops = [(item.switch_id, item.hop_num) for item in report.metadata]
    print(f"s5 INT count={report.count} init_ttl={report.init_ttl} hops={hops}", flush=True)


def setup_sink(switch: RunningSwitch) -> None:
    configure_cpu_mirror(switch, CLONE_SESSION)
    switch.client.on_packet_in(print_report)
