"""验证五交换机链路上的 TCP/UDP 遥测和 ICMP 转发"""

import subprocess
import sys
import time
from collections import Counter
from pathlib import Path
from queue import Queue
from tempfile import TemporaryDirectory

from p4net import Network
from scapy.layers.inet import IP, TCP, UDP
from scapy.utils import rdpcap

from controllers.flow_registration import FLOW_TABLE, FlowKey, FlowRegistrar
from controllers.s5 import decode_report
from int_proto import ETHERTYPE_IPV4, ETHERTYPE_TT_INT, IntHeader, PROTO_TCP, PROTO_UDP
from main import H1_IP, H5_IP, TCP_FLOW_NUM, UDP_FLOW_NUM, setup, topology
from tests.test_basic import FULL_METADATA_STACK, build_int_packet

TIME_THRESHOLD_US = 250_000
SECOND_THRESHOLD_US = 1_000_000
TCP_THRESHOLD_US = 1_000_000
SECOND_IP = "10.0.1.2"
NEW_FLOW_IP = "10.0.1.3"
SECOND_UDP = FlowKey(SECOND_IP, H5_IP, PROTO_UDP)
NEW_UDP = FlowKey(NEW_FLOW_IP, H5_IP, PROTO_UDP)
INIT_TTL = 64
PAYLOAD_SIZE = 32
TCP_EARLY = b"tt-int tcp early\n"
TCP_LATE = b"tt-int tcp late\n"
FULL_STACK = ((4, 4), (3, 3), (2, 2), (1, 1))
SINK_HOP = (5, 5)
CAPPED_STACK = ((2, 2), (1, 1))
SECOND_STACK = ((4, 4), (2, 2), (1, 1))
MAX_STACK = tuple(FULL_METADATA_STACK)
EXPECTED_INGRESS = {
    1: (NEW_FLOW_IP, None),
    2: (SECOND_IP, SECOND_STACK),
    3: (H1_IP, FULL_STACK),
    4: (SECOND_IP, ()),
    5: (H1_IP, ()),
    6: (SECOND_IP, ()),
    7: (H1_IP, FULL_STACK),
    8: (SECOND_IP, SECOND_STACK),
    9: (H1_IP, CAPPED_STACK),
    10: (H1_IP, MAX_STACK),
    11: (NEW_FLOW_IP, FULL_STACK),
}
# 第二条 UDP 流的首包已达条目上限，s5 在下一包才有空间插入
SINK_INSERTION_TAGS = {3, 4, 7, 11}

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
        for _ in range(2):
            conn.sendall(stream.readline())
"""

TCP_CLIENT = """
import socket
import sys
import time

src, dst, interval, *payloads = sys.argv[1:]
with socket.create_connection((dst, 1234), timeout=3, source_address=(src, 0)) as conn:
    with conn.makefile("rb") as stream:
        for index, encoded in enumerate(payloads):
            if index:
                time.sleep(float(interval))
            payload = bytes.fromhex(encoded)
            conn.sendall(payload)
            echoed = stream.readline()
            assert echoed == payload, echoed
"""


def _metadata_stack(header: IntHeader) -> tuple[tuple[int, int], ...]:
    return tuple((item.switch_id, item.hop_num) for item in header.metadata)


def _set_max_count(net: Network, count: int) -> None:
    for switch in net.switches.values():
        switch.client.write_register("max_cnt", UDP_FLOW_NUM, count)


def _send(net: Network, *tags: int) -> None:
    net.host("h1").exec([
        sys.executable, "-c", UDP_SENDER, H5_IP, str(INIT_TTL),
        str(PAYLOAD_SIZE), str(TIME_THRESHOLD_US / 1_000_000 + 0.1),
        *(f"{EXPECTED_INGRESS[tag][0]},{tag}" for tag in tags),
    ], timeout=5)


def _flow_number(switch, key: FlowKey) -> int | None:
    match = key.match()
    for entry in switch.client.list_table_entries(FLOW_TABLE):
        actual = {field: int.from_bytes(value, "big") for field, value in entry["match"].items()}
        if actual == match:
            return int.from_bytes(entry["params"]["flow_num"], "big")
    return None


def _wait_for_registration(net: Network, key: FlowKey) -> int:
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        flow_num = _flow_number(net.switch("s1"), key)
        if flow_num is not None:
            assert all(_flow_number(sw, key) == flow_num for sw in net.switches.values())
            return flow_num
        time.sleep(0.02)
    raise AssertionError(f"新流 {key} 未在 Source 注册")


def _exchange_packets(net: Network, registrar: FlowRegistrar) -> list[bytes]:
    for address in (SECOND_IP, NEW_FLOW_IP):
        net.host("h1").exec(["ip", "addr", "add", f"{address}/24", "dev", "h1-eth0"])
    second_flow_num = registrar.register(SECOND_UDP)
    assert second_flow_num is not None
    # 保留 s3 作为已封装流在中转交换机上未命中的测试场景
    net.switch("s3").client.delete_table_entry(FLOW_TABLE, SECOND_UDP.match())
    assert _flow_number(net.switch("s1"), NEW_UDP) is None

    for name, switch in net.switches.items():
        client = switch.client
        client.write_register("time_th", UDP_FLOW_NUM, TIME_THRESHOLD_US)
        if name != "s3":
            client.write_register("time_th", second_flow_num, SECOND_THRESHOLD_US)
            client.write_register("max_cnt", second_flow_num, len(SECOND_STACK))
    _set_max_count(net, 0)

    reports: Queue[bytes] = Queue()
    unregister = net.switch("s5").client.on_packet_in(
        lambda payload, _metadata: reports.put(payload)
    )
    try:
        # 从 last_ts=0 开始时，第一包也需要跨过时间阈值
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

            new_flow_num = _wait_for_registration(net, NEW_UDP)
            assert new_flow_num not in (UDP_FLOW_NUM, TCP_FLOW_NUM, second_flow_num)
            _send(net, 11)
            clones.append(reports.get(timeout=5))

            stdout, _ = receiver.communicate(timeout=10)
            assert receiver.poll() == 0, stdout
            expected = [bytes([tag]).hex().encode() * PAYLOAD_SIZE for tag in EXPECTED_INGRESS]
            assert stdout.splitlines() == expected, stdout
            assert reports.empty(), "收到了额外的 Sink 遥测副本"
        return clones
    finally:
        unregister()


def _tcp_echo(net: Network) -> None:
    with net.host("h5").popen(
        [sys.executable, "-c", TCP_SERVER, H5_IP],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
    ) as server:
        ready = server.stdout.readline()
        assert ready == b"ready\n", ready
        net.host("h1").exec(
            [sys.executable, "-c", TCP_CLIENT, H1_IP, H5_IP,
             str(TCP_THRESHOLD_US / 1_000_000 + 0.15), TCP_EARLY.hex(), TCP_LATE.hex()],
            timeout=6,
        )
        stdout, _ = server.communicate(timeout=6)
        assert server.poll() == 0, stdout


def _exchange_tcp(net: Network) -> None:
    for switch in net.switches.values():
        switch.client.write_register("time_th", TCP_FLOW_NUM, TCP_THRESHOLD_US)

    clients = [net.switch(name).client for name in ("s1", "s5")]
    udp_last_ts = [client.read_register("last_ts", UDP_FLOW_NUM) for client in clients]
    for client in clients:
        assert client.read_register("last_ts", TCP_FLOW_NUM) == 0

    samples: Queue[IntHeader] = Queue()

    def collect_sink_sample(payload: bytes, _metadata: dict[str, int]) -> None:
        report = decode_report(payload)
        if report.metadata and report.metadata[0].switch_id == SINK_HOP[0]:
            samples.put(report)

    unregister = net.switch("s5").client.on_packet_in(collect_sink_sample)
    try:
        _tcp_echo(net)
        # s5 应在 SYN 和超阈值的第二段应用数据上各插入一次
        for _ in range(2):
            report = samples.get(timeout=5)
            assert report.underlayer.proto == PROTO_TCP
            assert report.underlayer.ttl == INIT_TTL - 5, report.underlayer.ttl
            stack = _metadata_stack(report)
            assert stack == (SINK_HOP, *FULL_STACK), stack

        assert all(client.read_register("last_ts", TCP_FLOW_NUM) > 0 for client in clients)
        assert [client.read_register("last_ts", UDP_FLOW_NUM) for client in clients] == udp_last_ts
        assert samples.empty(), "同一 TCP 阈值窗口内重复收到 s5 的元数据"
    finally:
        unregister()


def _packets_to_h5(packets, protocol: int) -> list:
    return [packet for packet in packets
            if isinstance(packet.payload, IP) and packet.payload.dst == H5_IP
            and packet.payload.proto == protocol]


def _check_ingress(packets: list) -> None:
    assert len(packets) == len(EXPECTED_INGRESS)
    observed = {}
    for packet in packets:
        ip = packet.payload
        assert ip.ttl == INIT_TTL - 4
        marker = bytes(packet)[-PAYLOAD_SIZE:]
        assert marker == bytes([marker[0]]) * PAYLOAD_SIZE, marker
        if packet.type == ETHERTYPE_TT_INT:
            header = packet[IntHeader]
            assert header.init_ttl == INIT_TTL
            stack = _metadata_stack(header)
            assert header.count == len(stack)
        else:
            assert packet.type == ETHERTYPE_IPV4
            assert ip.len == ip.ihl * 4 + 8 + PAYLOAD_SIZE, ip.len
            stack = None
        observed[marker[0]] = (ip.src, stack)
    assert observed == EXPECTED_INGRESS, observed


def _check_egress(packets: list) -> None:
    payloads = []
    for packet in packets:
        assert packet.type == ETHERTYPE_IPV4
        ip = packet[IP]
        assert ip.proto == PROTO_UDP and ip.ttl == INIT_TTL - 5
        assert ip.len == ip.ihl * 4 + 8 + PAYLOAD_SIZE, ip.len
        payloads.append(bytes(packet[UDP].payload))
    assert payloads == [bytes([tag]) * PAYLOAD_SIZE for tag in EXPECTED_INGRESS], payloads


def _check_clones(clones: list[bytes]) -> None:
    reported_stacks = []
    for payload in clones:
        report = decode_report(payload)
        assert report.underlayer.proto == PROTO_UDP
        assert report.init_ttl == INIT_TTL
        assert report.underlayer.ttl == INIT_TTL - 5
        reported_stacks.append((report.underlayer.src, _metadata_stack(report)))
    expected = Counter(
        (source, (SINK_HOP, *stack) if tag in SINK_INSERTION_TAGS else stack)
        for tag, (source, stack) in EXPECTED_INGRESS.items()
        if stack is not None
    )
    assert Counter(reported_stacks) == expected, reported_stacks


def _check_tcp_wire(ingress: list, egress: list) -> None:
    stacks = {}
    for tagged, plain in zip(ingress, egress, strict=True):
        assert tagged.type == ETHERTYPE_TT_INT and plain.type == ETHERTYPE_IPV4
        header = tagged[IntHeader]
        stack = _metadata_stack(header)
        assert header.count == len(stack)
        assert tagged.payload.len == plain[IP].len + 2 + 2 * header.count

        tcp_length = plain[IP].len - plain[IP].ihl * 4
        assert bytes(header.payload)[:tcp_length] == bytes(plain[TCP])[:tcp_length]
        payload = bytes(plain[TCP].payload)
        if payload in (TCP_EARLY, TCP_LATE):
            stacks[payload] = stack

    assert stacks == {TCP_EARLY: (), TCP_LATE: FULL_STACK}, stacks


def run() -> None:
    with TemporaryDirectory(prefix="tt-int-") as directory:
        root = Path(directory)
        pcap = root / "pcap"
        with Network(topology, log_dir=root / "log", pcap_dir=pcap) as net:
            registrar = setup(net)
            clones = _exchange_packets(net, registrar)
            pings = net.pingall(count=1, timeout=2)
            assert pings == {("h1", "h5"): True, ("h5", "h1"): True}, pings
            _exchange_tcp(net)
            assert _flow_number(net.switch("s1"), FlowKey(H5_IP, H1_IP, PROTO_TCP)) is None

        ingress = rdpcap(str(pcap / "s5-eth1_in.pcap"))
        egress = rdpcap(str(pcap / "s5-eth2_out.pcap"))
        _check_ingress(_packets_to_h5(ingress, PROTO_UDP))
        _check_egress(_packets_to_h5(egress, PROTO_UDP))
        _check_clones(clones)
        _check_tcp_wire(_packets_to_h5(ingress, PROTO_TCP), _packets_to_h5(egress, PROTO_TCP))

    print("[PASS] P4Net 端到端：新流注册、TCP/UDP 遥测、Sink 上送和 ICMP 转发")


if __name__ == "__main__":
    run()
