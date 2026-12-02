"""五交换机 TT-INT 拓扑与启动配置"""

import sys
from ipaddress import IPv4Interface
from pathlib import Path

from p4net import Network
from p4net.topo import Topology

from controllers.flow_registration import FLOW_DISCOVERY_SESSION, FlowKey, FlowRegistrar
from controllers.mirroring import CPU_PORT, configure_cpu_mirror
from controllers.s5 import setup_sink
from int_proto import PROTO_TCP, PROTO_UDP

ROOT = Path(__file__).resolve().parent
HOST_ADDRESSES = {
    "h1": IPv4Interface("10.0.1.1/24"),
    "h5": IPv4Interface("10.0.5.5/24"),
}
HOST_GATEWAYS = {"h1": "10.0.1.254", "h5": "10.0.5.254"}
H1_IP = str(HOST_ADDRESSES["h1"].ip)
H5_IP = str(HOST_ADDRESSES["h5"].ip)
UDP_FLOW_NUM = 0
TCP_FLOW_NUM = 1


def build_topology() -> Topology:
    topo = Topology()
    for name, address in HOST_ADDRESSES.items():
        topo.add_host(name, ip=str(address), default_route=HOST_GATEWAYS[name])

    roles = ("source", "transit", "transit", "transit", "sink")
    for number, role in enumerate(roles, start=1):
        topo.add_switch(
            f"s{number}",
            p4_src=ROOT / "p4src" / f"{role}.p4",
            device_id=number,
            grpc_port=50000 + number,
            thrift_port=10000 + number,
            cpu_port=CPU_PORT if role in ("source", "sink") else None,
        )

    topo.add_link(
        "h1", "s1", port_a=0, port_b=1,
        mac_a="00:00:0a:00:01:01", mac_b="00:01:0a:00:01:01",
    )
    for left in range(1, len(roles)):
        right = left + 1
        topo.add_link(
            f"s{left}", f"s{right}", port_a=2, port_b=1,
            mac_a=f"00:01:0a:00:{left:02x}:{right:02x}",
            mac_b=f"00:01:0a:00:{right:02x}:{left:02x}",
        )
    topo.add_link(
        "s5", "h5", port_a=2, port_b=0,
        mac_a="00:01:0a:00:05:05", mac_b="00:00:0a:00:05:05",
    )
    return topo


topology = build_topology()


def setup(net: Network) -> FlowRegistrar:
    for name, gateway in HOST_GATEWAYS.items():
        (_, local, peer), = net.topology.neighbors_of(name)
        net.host(name).exec([
            "ip", "neigh", "replace", gateway, "lladdr", peer.mac,
            "dev", local.iface_name, "nud", "permanent",
        ])

    for name, switch in net.switches.items():
        client = switch.client
        client.set_default_action("MyIngress.ipv4_lpm", "MyIngress.drop")
        client.set_default_action(
            "MyEgress.int_table", "MyEgress.add_int_metadata",
            {"swid": switch.bmv2.device_id},
        )
        ports = net.topology.port_assignments(name)
        for port, host_name in ((1, "h1"), (2, "h5")):
            peer = ports[port]
            address = HOST_ADDRESSES[host_name]
            prefix = f"{address.ip}/32" if peer.node == host_name else str(address.network)
            client.insert_table_entry(
                "MyIngress.ipv4_lpm",
                {"hdr.ipv4.dstAddr": prefix},
                "MyIngress.ipv4_forward",
                {"dstAddr": peer.mac, "port": port},
            )
    setup_sink(net.switch("s5"))
    source = net.switch("s1")
    capacity = source.client.index.register_by_name("last_ts").size
    registrar = FlowRegistrar([switch.client for switch in net.switches.values()], capacity)
    for protocol in (PROTO_UDP, PROTO_TCP):
        registrar.register(FlowKey(H1_IP, H5_IP, protocol))
    source.client.on_packet_in(registrar.handle_packet_in)
    configure_cpu_mirror(source, FLOW_DISCOVERY_SESSION)
    return registrar


if __name__ == "__main__":
    from p4net.cli.main import main

    raise SystemExit(main([
        __file__, "--log-dir", str(ROOT / "log"), "--pcap-dir", str(ROOT / "pcap"),
        *sys.argv[1:],
    ]))
