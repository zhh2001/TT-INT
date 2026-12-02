"""验证五交换机链路上的 UDP 遥测和 IPv4 普通转发。"""

import subprocess
import sys
import time
from collections import Counter
from pathlib import Path
from queue import Queue
from tempfile import TemporaryDirectory

from p4net import Network
from scapy.layers.inet import IP, UDP
from scapy.utils import rdpcap

from controllers.s5 import decode_report
from int_proto import IntHeader, PROTO_INT, PROTO_UDP
from main import FLOW_NUM, H1_IP, H5_IP, setup, topology
from tests.test_basic import FULL_METADATA_STACK, build_int_packet

TIME_THRESHOLD_US = 250_000
SECOND_THRESHOLD_US = 1_000_000
SECOND_IP = "10.0.1.2"
SECOND_FLOW_NUM = 1
UNCONFIGURED_IP = "10.0.1.3"
INIT_TTL = 64
PAYLOAD_SIZE = 32
FULL_STACK = ((4, 4), (3, 3), (2, 2), (1, 1))
CAPPED_STACK = ((2, 2), (1, 1))
SECOND_STACK = ((4, 4), (2, 2), (1, 1))
MAX_STACK = tuple(FULL_METADATA_STACK)
EXPECTED_INGRESS = {
    1: (UNCONFIGURED_IP, None),
    2: (SECOND_IP, SECOND_STACK),
    3: (H1_IP, FULL_STACK),
    4: (SECOND_IP, ()),
    5: (H1_IP, ()),
    6: (SECOND_IP, ()),
    7: (H1_IP, FULL_STACK),
    8: (SECOND_IP, SECOND_STACK),
    9: (H1_IP, CAPPED_STACK),
    10: (H1_IP, MAX_STACK),
}

UDP_RECEIVER = """
import socket
import sys

address, count = sys.argv[1:]
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
    sock.bind((address, 1234))
    sock.settimeout(10)
    print("ready", flush=True)
    for _ in range(int(count)):
        print(sock.recv(1024).hex(), flush=True)
"""

UDP_SENDER = """
import socket
import sys
import time

dst, ttl, payload_size, interval, *packets = sys.argv[1:]
for spec in packets:
    src, tag = spec.split(",")
    if tag == "6":
        time.sleep(float(interval))
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind((src, 4321))
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, int(ttl))
        sock.sendto(bytes([int(tag)]) * int(payload_size), (dst, 1234))
"""

FRAME_SENDER = """
import socket
import sys

with socket.socket(socket.AF_PACKET, socket.SOCK_RAW) as sock:
    sock.bind(("h1-eth0", 0))
    sock.send(bytes.fromhex(sys.argv[1]))
"""

TCP_SERVER = """
import socket
import sys

with socket.socket() as listener:
    listener.bind((sys.argv[1], 1234))
    listener.listen(1)
    listener.settimeout(5)
    print("ready", flush=True)
    conn, _ = listener.accept()
    with conn, conn.makefile("rb") as stream:
        conn.settimeout(5)
        conn.sendall(stream.readline())
"""

TCP_CLIENT = r"""
import socket
import sys

src, dst = sys.argv[1:]
payload = b"tt-int tcp\n"
with socket.create_connection((dst, 1234), timeout=3, source_address=(src, 0)) as conn:
    conn.sendall(payload)
    with conn.makefile("rb") as stream:
        echoed = stream.readline()
        assert echoed == payload, echoed
"""


def _metadata_stack(header: IntHeader) -> tuple[tuple[int, int], ...]:
    return tuple((item.switch_id, item.hop_num) for item in header.metadata)


def _set_max_count(net: Network, count: int) -> None:
    for switch in net.switches.values():
        switch.client.write_register("max_cnt", FLOW_NUM, count)


def _send(net: Network, *tags: int) -> None:
    net.host("h1").exec([
        sys.executable, "-c", UDP_SENDER, H5_IP, str(INIT_TTL),
        str(PAYLOAD_SIZE), str(TIME_THRESHOLD_US / 1_000_000 + 0.1),
        *(f"{EXPECTED_INGRESS[tag][0]},{tag}" for tag in tags),
    ], timeout=5)


def _exchange_packets(net: Network) -> list[bytes]:
    for address in (SECOND_IP, UNCONFIGURED_IP):
        net.host("h1").exec(["ip", "addr", "add", f"{address}/24", "dev", "h1-eth0"])
    for name, switch in net.switches.items():
        client = switch.client
        client.write_register("time_th", FLOW_NUM, TIME_THRESHOLD_US)
        # s3 没有流 1 的表项，带 INT 的报文应直接继续转发。
        if name != "s3":
            client.insert_table_entry(
                "MyIngress.flow_id_table",
                {"hdr.ipv4.srcAddr": SECOND_IP, "hdr.ipv4.dstAddr": H5_IP},
                "MyIngress.set_flow_num",
                {"flow_num": SECOND_FLOW_NUM},
            )
            client.write_register("time_th", SECOND_FLOW_NUM, SECOND_THRESHOLD_US)
            client.write_register("max_cnt", SECOND_FLOW_NUM, len(SECOND_STACK))
    _set_max_count(net, 0)

    reports: Queue[bytes] = Queue()
    unregister = net.switch("s5").client.on_packet_in(
        lambda payload, _metadata: reports.put(payload)
    )
    try:
        # 从 last_ts=0 开始时，第一包也需要跨过时间阈值。
        time.sleep(SECOND_THRESHOLD_US / 1_000_000)
        with net.host("h5").popen(
            [sys.executable, "-c", UDP_RECEIVER, H5_IP, str(len(EXPECTED_INGRESS))],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
        ) as receiver:
            ready = receiver.stdout.readline()
            assert ready == b"ready\n", ready
            _send(net, 1, 2, 3, 4, 5, 6, 7)
            clones = [reports.get(timeout=5) for _ in range(6)]

            _set_max_count(net, 2)
            time.sleep(SECOND_THRESHOLD_US / 1_000_000)
            _send(net, 8, 9)
            clones.extend(reports.get(timeout=5) for _ in range(2))

            packet = build_int_packet(10, FULL_METADATA_STACK)
            net.host("h1").exec(
                [sys.executable, "-c", FRAME_SENDER, bytes(packet).hex()], timeout=5
            )
            clones.append(reports.get(timeout=5))

            stdout, _ = receiver.communicate(timeout=10)
            assert receiver.poll() == 0, stdout
            expected = [bytes([tag]).hex().encode() * PAYLOAD_SIZE for tag in EXPECTED_INGRESS]
            assert stdout.splitlines() == expected, stdout
            assert reports.empty(), "收到了额外的 Sink 遥测副本"
        return clones
    finally:
        unregister()


def _check_ipv4_passthrough(net: Network) -> None:
    pings = net.pingall(count=1, timeout=2)
    assert pings == {("h1", "h5"): True, ("h5", "h1"): True}, pings

    with net.host("h5").popen(
        [sys.executable, "-c", TCP_SERVER, H5_IP],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
    ) as server:
        ready = server.stdout.readline()
        assert ready == b"ready\n", ready
        net.host("h1").exec(
            [sys.executable, "-c", TCP_CLIENT, H1_IP, H5_IP], timeout=6
        )
        stdout, _ = server.communicate(timeout=6)
        assert server.poll() == 0, stdout


def _udp_flow_packets(path: Path) -> list:
    packets = [packet for packet in rdpcap(str(path))
               if IP in packet and packet[IP].dst == H5_IP
               and packet[IP].proto in (PROTO_INT, PROTO_UDP)]
    assert len(packets) == len(EXPECTED_INGRESS), f"{path.name} 收到 {len(packets)} 个测试包"
    return packets


def _check_ingress(path: Path) -> None:
    observed = {}
    for packet in _udp_flow_packets(path):
        ip = packet[IP]
        assert ip.ttl == INIT_TTL - 4
        marker = bytes(packet)[-PAYLOAD_SIZE:]
        assert marker == bytes([marker[0]]) * PAYLOAD_SIZE, marker
        if ip.proto == PROTO_INT:
            header = packet[IntHeader]
            assert header.init_ttl == INIT_TTL
            stack = _metadata_stack(header)
            assert header.count == len(stack)
        else:
            assert ip.proto == PROTO_UDP
            assert ip.len == ip.ihl * 4 + 8 + PAYLOAD_SIZE, ip.len
            stack = None
        observed[marker[0]] = (ip.src, stack)
    assert observed == EXPECTED_INGRESS, observed


def _check_egress(path: Path) -> None:
    payloads = []
    for packet in _udp_flow_packets(path):
        ip = packet[IP]
        assert ip.proto == PROTO_UDP and ip.ttl == INIT_TTL - 5
        assert ip.len == ip.ihl * 4 + 8 + PAYLOAD_SIZE, ip.len
        payloads.append(bytes(packet[UDP].payload))
    assert payloads == [bytes([tag]) * PAYLOAD_SIZE for tag in EXPECTED_INGRESS], payloads


def _check_clones(clones: list[bytes]) -> None:
    upstream_stacks = []
    for payload in clones:
        report = decode_report(payload)
        assert report.init_ttl == INIT_TTL
        stack = _metadata_stack(report)
        # 克隆进入 egress 时，s5 可能再插入一条。达到上限的报文除外。
        upstream = stack[1:] if stack[:1] == ((5, 4),) else stack
        if upstream in (CAPPED_STACK, SECOND_STACK, MAX_STACK):
            assert stack == upstream, stack
        upstream_stacks.append((report.underlayer.src, upstream))
    expected = Counter((source, stack) for source, stack in EXPECTED_INGRESS.values()
                       if stack is not None)
    assert Counter(upstream_stacks) == expected, upstream_stacks


def run() -> None:
    with TemporaryDirectory(prefix="tt-int-") as directory:
        root = Path(directory)
        pcap = root / "pcap"
        with Network(topology, log_dir=root / "log", pcap_dir=pcap) as net:
            setup(net)
            clones = _exchange_packets(net)
            _check_ipv4_passthrough(net)

        _check_ingress(pcap / "s5-eth1_in.pcap")
        _check_egress(pcap / "s5-eth2_out.pcap")
        _check_clones(clones)

    print("[PASS] P4Net 端到端：UDP 遥测、Sink 上送和 ICMP/TCP 转发")


if __name__ == "__main__":
    run()
