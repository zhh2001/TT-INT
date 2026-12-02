"""验证五交换机链路上的时间阈值、条目上限和 Sink 行为。"""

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

TIME_THRESHOLD_US = 250_000
INIT_TTL = 64
PAYLOAD_SIZE = 32
FULL_STACK = ((4, 4), (3, 3), (2, 2), (1, 1))
CAPPED_STACK = ((2, 2), (1, 1))
EXPECTED_STACKS = {1: FULL_STACK, 2: (), 3: FULL_STACK, 4: CAPPED_STACK}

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

src, dst, ttl, payload_size, interval, *tags = sys.argv[1:]
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
    sock.bind((src, 4321))
    sock.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, int(ttl))
    for tag in map(int, tags):
        if tag == 3:
            time.sleep(float(interval))
        sock.sendto(bytes([tag]) * int(payload_size), (dst, 1234))
"""


def _metadata_stack(header: IntHeader) -> tuple[tuple[int, int], ...]:
    return tuple((item.switch_id, item.hop_num) for item in header.metadata)


def _set_max_count(net: Network, count: int) -> None:
    for switch in net.switches.values():
        switch.client.write_register("max_cnt", FLOW_NUM, count)


def _send(net: Network, *tags: int) -> None:
    net.host("h1").exec([
        sys.executable, "-c", UDP_SENDER, H1_IP, H5_IP, str(INIT_TTL),
        str(PAYLOAD_SIZE), str(TIME_THRESHOLD_US / 1_000_000 + 0.1),
        *map(str, tags),
    ], timeout=5)


def _exchange_packets(net: Network) -> list[bytes]:
    for switch in net.switches.values():
        switch.client.write_register("time_th", FLOW_NUM, TIME_THRESHOLD_US)
    _set_max_count(net, 16)

    reports: Queue[bytes] = Queue()
    unregister = net.switch("s5").client.on_packet_in(
        lambda payload, _metadata: reports.put(payload)
    )
    try:
        # 从 last_ts=0 开始时，第一包也需要跨过时间阈值。
        time.sleep(TIME_THRESHOLD_US / 1_000_000)
        with net.host("h5").popen(
            [sys.executable, "-c", UDP_RECEIVER, H5_IP, str(len(EXPECTED_STACKS))],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
        ) as receiver:
            ready = receiver.stdout.readline()
            assert ready == b"ready\n", ready
            _send(net, 1, 2, 3)
            clones = [reports.get(timeout=5) for _ in range(3)]

            _set_max_count(net, 2)
            time.sleep(TIME_THRESHOLD_US / 1_000_000)
            _send(net, 4)
            clones.append(reports.get(timeout=5))

            stdout, _ = receiver.communicate(timeout=10)
            assert receiver.poll() == 0, stdout
            expected = [bytes([tag]).hex().encode() * PAYLOAD_SIZE for tag in EXPECTED_STACKS]
            assert stdout.splitlines() == expected, stdout
            assert reports.empty(), "收到了额外的 Sink 遥测副本"
        return clones
    finally:
        unregister()


def _flow_packets(path: Path) -> list:
    packets = [packet for packet in rdpcap(str(path))
               if IP in packet and packet[IP].src == H1_IP and packet[IP].dst == H5_IP]
    assert len(packets) == len(EXPECTED_STACKS), f"{path.name} 收到 {len(packets)} 个测试包"
    return packets


def _check_ingress(path: Path) -> None:
    stacks = {}
    for packet in _flow_packets(path):
        ip = packet[IP]
        assert ip.proto == PROTO_INT and ip.ttl == INIT_TTL - 4
        header = packet[IntHeader]
        assert header.init_ttl == INIT_TTL
        stack = _metadata_stack(header)
        assert header.count == len(stack)
        marker = bytes(packet)[-PAYLOAD_SIZE:]
        assert marker == bytes([marker[0]]) * PAYLOAD_SIZE, marker
        stacks[marker[0]] = stack
    assert stacks == EXPECTED_STACKS, stacks


def _check_egress(path: Path) -> None:
    payloads = []
    for packet in _flow_packets(path):
        ip = packet[IP]
        assert ip.proto == PROTO_UDP and ip.ttl == INIT_TTL - 5
        assert ip.len == ip.ihl * 4 + 8 + PAYLOAD_SIZE, ip.len
        payloads.append(bytes(packet[UDP].payload))
    assert payloads == [bytes([tag]) * PAYLOAD_SIZE for tag in EXPECTED_STACKS], payloads


def _check_clones(clones: list[bytes]) -> None:
    upstream_stacks = []
    for payload in clones:
        report = decode_report(payload)
        assert report.init_ttl == INIT_TTL
        stack = _metadata_stack(report)
        # 克隆进入 egress 时，s5 可能再插入一条。达到上限的报文除外。
        upstream = stack[1:] if stack[:1] == ((5, 4),) else stack
        assert upstream != CAPPED_STACK or stack == CAPPED_STACK, stack
        upstream_stacks.append(upstream)
    assert Counter(upstream_stacks) == Counter(EXPECTED_STACKS.values()), upstream_stacks


def run() -> None:
    with TemporaryDirectory(prefix="tt-int-") as directory:
        root = Path(directory)
        pcap = root / "pcap"
        with Network(topology, log_dir=root / "log", pcap_dir=pcap) as net:
            setup(net)
            clones = _exchange_packets(net)

        _check_ingress(pcap / "s5-eth1_in.pcap")
        _check_egress(pcap / "s5-eth2_out.pcap")
        _check_clones(clones)

    print("[PASS] P4Net 端到端：时间阈值、条目上限、UDP 交付和 Sink 上送")


if __name__ == "__main__":
    run()
