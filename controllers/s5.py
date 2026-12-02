"""通过 P4Runtime 接收 Sink 的遥测副本。"""

import subprocess

from p4net.network import RunningSwitch
from scapy.layers.inet import IP
from scapy.layers.l2 import Ether

from int_proto import IntHeader, PROTO_INT

CPU_PORT = 510
CLONE_SESSION = 105


def decode_report(payload: bytes) -> IntHeader:
    frame = Ether(payload)
    ip = frame.getlayer(IP)
    if ip is None or ip.proto != PROTO_INT:
        raise ValueError("Sink 上送的报文没有 INT 头")

    report = ip.getlayer(IntHeader)
    if report is None or report.count != len(report.metadata):
        raise ValueError("Sink 上送的 INT 元数据不完整")

    # 克隆保留 IPv4 头里的原长度，按实际收到的字节数检查截断位置。
    report_length = 14 + ip.ihl * 4 + 2 + report.count * 2
    if len(payload) != report_length:
        raise ValueError(f"Sink 上送的报文长度应为 {report_length}，实际为 {len(payload)}")
    return report


def print_report(payload: bytes, _metadata: dict[str, int]) -> None:
    report = decode_report(payload)
    hops = [(item.switch_id, item.hop_num) for item in report.metadata]
    print(f"s5 INT count={report.count} init_ttl={report.init_ttl} hops={hops}", flush=True)


def setup_sink(switch: RunningSwitch) -> None:
    cli = subprocess.run(
        ["simple_switch_CLI", "--thrift-port", str(switch.bmv2.thrift_port)],
        input=f"mirroring_add {CLONE_SESSION} {CPU_PORT}\nmirroring_get {CLONE_SESSION}\n",
        text=True,
        capture_output=True,
        check=True,
        timeout=5,
    )
    if f"MirroringSessionConfig(port={CPU_PORT}," not in cli.stdout:
        raise RuntimeError(f"配置 s5 克隆会话 {CLONE_SESSION} 失败\n{cli.stdout}{cli.stderr}")

    switch.client.on_packet_in(print_report)
