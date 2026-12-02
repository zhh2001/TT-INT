# TT-INT

A Time-Threshold-Based Lightweight In-Band Network Telemetry Scheme for P4-Enabled Programmable Networks.

论文发表于 *IEEE Transactions on Network and Service Management*，DOI: [10.1109/TNSM.2026.3688086](https://doi.org/10.1109/TNSM.2026.3688086)。

本仓库在 BMv2 上实现 TT-INT 论文中的基础时间阈值机制，并提供两套自动化测试。

## 仓库结构

```
.
├── p4src/                         P4_16 数据平面
│   ├── source.p4                  INT 源节点入口（INT_NODE_TYPE=1）
│   ├── transit.p4                 INT 中转节点入口（INT_NODE_TYPE=2）
│   ├── sink.p4                    INT 汇聚节点入口（INT_NODE_TYPE=3）
│   └── include/                   parser / ingress / egress / deparser / 寄存器
├── controllers/                   Source 新流注册、Sink 遥测上送和克隆会话配置
├── int_proto.py                   Scapy 侧的 INT 头和元数据定义
├── tools/                         拓扑数据、收发辅助脚本
├── main.py                        P4Net 五交换机拓扑、启动入口和表项配置
├── tests/
│   ├── run.sh                     无 root 的 BMv2 功能测试
│   ├── test_basic.py              两跳时间阈值测试
│   ├── topo.py                    unshare 命名空间内搭 veth + simple_switch
│   ├── run_p4net.sh               五交换机端到端测试入口
│   ├── test_flow_registration.py  新流分配、容量和重试测试
│   └── test_p4net.py              TCP/UDP 遥测、Sink 上送与 ICMP 转发测试
└── pyproject.toml                 uv 管理的 Python 依赖
```

## 数据平面要点

INT 头：

```
+--------+----------+
| count  | init_ttl |
+--------+----------+
```

INT 元数据栈中每条记录：

```
+-----------+---------+
| switch_id | hop_num |
+-----------+---------+
```

每台交换机维护三个按流索引（`flowId_t`，宽度 `⌈log2 N_FLOW⌉`）的寄存器：

| 寄存器       | 含义                                     |
| ------------ | ---------------------------------------- |
| `time_th`    | 该流的时间阈值（单位：微秒）             |
| `last_ts`    | 该流上次插入遥测元数据的时间戳           |
| `max_cnt`    | 单包允许携带的最大遥测条目数             |

`flow_id_table` 按 IPv4 源地址、目的地址和协议号查找 `flow_num`。Source 为命中流表的 TCP/UDP 报文添加 INT 头，两种协议使用不同的寄存器索引。其余普通 IPv4 报文按原协议转发。带 INT 头的报文只在流表命中的交换机上继续插入遥测。

Source 发现从主机侧进入 INT 域的 TCP/UDP 新流时，通过 PacketIn 上报流键。上送的副本只保留以太网和 IPv4 基本头。控制器为该流分配唯一索引，先配置 Sink 和中转交换机，最后配置 Source。注册完成后的报文开始携带 INT，等待期间的原报文照常转发。

同一流的重复上报沿用同一索引。下发失败时，该流后续上报从未确认的交换机继续。当前运行期间最多登记 1024 条流，包含启动时预配置的两条流。槽位用满后，新流走普通转发。

本仓库采用本地实验 EtherType `0x88B5` 标记 INT 域内帧。IPv4 `Protocol` 保留原值，论文图 2 中的两字节 INT 头紧接 IPv4 头。域内交换机按以下布局解析报文。 [RFC 9542](https://www.rfc-editor.org/rfc/rfc9542.html#section-3)

```text
Ethernet (0x88B5) | IPv4 | INT 头 | 元数据栈 | TCP/UDP
```

`egress` 中的判定逻辑严格按论文 Algorithm 2：

```
delta = ingress_global_timestamp - last_ts[flow_num]
if delta >= time_th[flow_num] && count < get_max_cnt(flow_num):
    push (switch_id, init_ttl - ipv4.ttl)
    count += 1
    ipv4.totalLen += METADATA_LENGTH_INT
    last_ts[flow_num] = ingress_global_timestamp
```

Source 在添加 INT 头时将当时的 IPv4 TTL 保存为 `init_ttl`。Sink 在 ingress 克隆报文，将原报文的流索引、入向时间戳和转发后的 TTL 传给副本。末跳插入判定在副本的 egress 中执行一次，成功插入才更新 `last_ts`，副本随后截断到元数据栈末尾并通过 CPU 端口上送。原报文剥离 INT 信息后恢复 EtherType `0x0800` 和 IPv4 长度，再正常转发。

## 环境依赖

- Linux 5.4+、Python 3.10+，以及 `ip`、`tc`、`sysctl`、`ping` 等工具
- p4c 1.2.5+（`p4c`、`p4c-bm2-ss`）
- BMv2（`simple_switch`、`simple_switch_CLI`、`simple_switch_grpc`）
- uv 0.11+，用于安装 P4Net 1.13.0、Scapy 等 Python 依赖
- 内核支持非特权 user namespace（运行 `tests/run.sh` 时无需 root）

在仓库根目录安装 Python 依赖。

```bash
uv sync --locked
```

## 快速开始

### 不需要 root 的 BMv2 功能测试

```
bash tests/run.sh
```

执行流程：

1. 用 `p4c-bm2-ss` 编译 `source.p4` / `transit.p4` / `sink.p4`；
2. `uv sync` 拉起测试用虚拟环境；
3. `unshare -mUrn` 进入用户 + 挂载 + 网络命名空间，重挂 sysfs；
4. 在 ns 内创建 veth 对，串成 `h_a — s1(source) — s2(transit) — h_b`；
5. 启动两台 `simple_switch`，通过 thrift 下发流表与寄存器初值；
6. 顺序发出 3 个 UDP 数据包，验证：
   - 首包：两跳都插入元数据，`count=2`，栈顺序 `[(s2,2), (s1,1)]`；
   - 阈值内的紧随包：两跳都跳过插入，`count=0`；
   - 超出阈值后的下一个包：恢复完整插入，`count=2`。

测试还验证默认上限和显式配置的 255 条上限。报文可以从 254 条增加到 255 条，满栈后保留已有遥测和 UDP 内容。

### P4Net 五交换机端到端测试

```bash
sudo bash tests/run_p4net.sh
```

测试复用 `main.py` 中的 `h1 — s1 — s2 — s3 — s4 — s5 — h5` 拓扑，从 `h1` 交错发送已配置的 UDP 流和一条新流。测试验证新流首包普通转发，五台交换机完成注册后开始携带 INT。测试还检查阈值内跳过、超阈值恢复，以及满 255 条时 Sink 能完整上送元数据和交付原始 UDP 载荷。

同一地址对的 TCP 回显测试检查阈值内外的遥测插入、Sink 剥离前后的 TCP 段内容，以及 TCP/UDP 寄存器的独立性。测试还核对副本中的末跳编号和采样次数，并检查双向 ICMP 连通。

运行以下命令可单独验证重复上报、索引用满和下发重试。

```bash
.venv/bin/python -m pytest -q tests/test_flow_registration.py
```

### 交互式启动整张网络

```bash
sudo .venv/bin/python main.py
```

在 `p4net>` 中可用 `pingall` 检查双向连通，或用 `s5 table dump MyIngress.ipv4_lpm` 查看转发表。拓扑默认对 `h1` 到 `h5` 的 TCP 和 UDP 流启用遥测。发送该方向的报文后，控制器会打印 Sink 上送的 INT 头和元数据。

```text
h1 cmd python3 -c 'import socket; socket.socket(socket.AF_INET, socket.SOCK_DGRAM).sendto(b"TT-INT", ("10.0.5.5", 1234))'
```

使用 `exit` 关闭拓扑。交换机日志位于 `log/`，端口抓包位于 `pcap/`。

## 配置时间阈值与最大条数

默认值在 `p4src/include/global.p4` 中：

```c
const timestamp_t DEFAULT_TIME_THRESHOLD = 48w1_000_000;  // 1 s
const bit<8>      DEFAULT_MAX_COUNT      = MAX_INT_METADATA;
```

元数据栈容量按论文 Algorithm 2 设为 255 条。本仓库用 `max_cnt=0` 表示未配置上限，此时使用默认值 255。也可显式配置为 1~255。

在 `p4net>` 中运行 `s1 table dump MyIngress.flow_id_table`，可查看每条已注册流的 `flow_num`。使用该索引通过 BMv2 Thrift 改写寄存器。五台交换机的 Thrift 端口为 `10001`~`10005`。以 `s1` 预配置的 UDP 流 0 为例，先连接交换机。

```bash
simple_switch_CLI --thrift-port 10001
```

在 CLI 中将阈值设为 100 ms，单包上限设为 8 条。

```text
register_write time_th 0 100000
register_write max_cnt 0 8
```

## 引用

```bibtex
@ARTICLE{11495244,
  author={Zhang, Henghua and Chen, Jue and Wu, Yuhang and Xiong, Yujie},
  journal={IEEE Transactions on Network and Service Management}, 
  title={TT-INT: A Time-Threshold-Based Lightweight In-Band Network Telemetry Scheme for P4-Enabled Programmable Networks}, 
  year={2026},
  volume={23},
  pages={4335-4354},
  doi={10.1109/TNSM.2026.3688086},
  ISSN={1932-4537},
}
```
