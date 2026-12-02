"""验证新流注册的去重、容量上限和写入重试"""

from concurrent.futures import ThreadPoolExecutor

import pytest
from p4net.control.exceptions import DuplicateEntryError, P4RuntimeError

from controllers.flow_registration import FLOW_ACTION, FLOW_TABLE, FlowKey, FlowRegistrar
from int_proto import PROTO_TCP, PROTO_UDP

UDP_FLOW = FlowKey("10.0.1.1", "10.0.5.5", PROTO_UDP)
TCP_FLOW = FlowKey("10.0.1.1", "10.0.5.5", PROTO_TCP)


class SwitchTable:
    def __init__(self, name, writes):
        self.name = name
        self.writes = writes
        self.entries = {}
        self.fail_once = None

    def insert_table_entry(self, table, match, action, params):
        assert table == FLOW_TABLE and action == FLOW_ACTION
        self.writes.append((self.name, params["flow_num"]))
        failure = self.fail_once
        self.fail_once = None
        if failure == "before":
            raise P4RuntimeError("写入失败")
        key = tuple(match.items())
        if key in self.entries:
            raise DuplicateEntryError("条目已存在")
        self.entries[key] = params["flow_num"]
        if failure == "after":
            raise P4RuntimeError("已写入，确认丢失")

    def list_table_entries(self, table):
        assert table == FLOW_TABLE
        return [
            {
                "match": {field: value.to_bytes(4, "big") for field, value in key},
                "action": FLOW_ACTION,
                "params": {"flow_num": number.to_bytes(2, "big")},
            }
            for key, number in self.entries.items()
        ]


def test_duplicate_reports_share_an_index_and_capacity_is_bounded():
    writes = []
    path = [SwitchTable(name, writes) for name in ("source", "transit", "sink")]
    capacity = 1024
    registrar = FlowRegistrar(path, capacity=capacity)

    with ThreadPoolExecutor(max_workers=4) as executor:
        assert list(executor.map(registrar.register, [UDP_FLOW] * 4)) == [0] * 4
    assert writes == [("sink", 0), ("transit", 0), ("source", 0)]

    for index in range(1, capacity):
        src = f"10.2.{index // 256}.{index % 256}"
        assert registrar.register(FlowKey(src, UDP_FLOW.dst, PROTO_UDP)) == index

    assert registrar.register(TCP_FLOW) is None
    assert registrar.register(UDP_FLOW) == 0
    assert len(writes) == capacity * len(path)


@pytest.mark.parametrize("failure", ["before", "after"])
def test_retry_retains_the_index_and_enables_the_source_last(failure):
    writes = []
    source, transit, sink = [SwitchTable(name, writes) for name in ("source", "transit", "sink")]
    transit.fail_once = failure
    registrar = FlowRegistrar([source, transit, sink], capacity=2)

    with pytest.raises(P4RuntimeError):
        registrar.register(UDP_FLOW)
    assert writes == [("sink", 0), ("transit", 0)]
    assert not source.entries

    assert registrar.register(UDP_FLOW) == 0
    assert writes == [("sink", 0), ("transit", 0), ("transit", 0), ("source", 0)]
    assert all(switch.entries == {tuple(UDP_FLOW.match().items()): 0}
               for switch in (source, transit, sink))
    assert registrar.register(TCP_FLOW) == 1
