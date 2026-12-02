#ifndef _HEADERS_P4_
#define _HEADERS_P4_

#ifndef V1MODEL_VERSION
#define V1MODEL_VERSION 20200408
#endif

#include <core.p4>
#include <v1model.p4>

#define MAX_INT_METADATA 255

#define HEADER_LENGTH_ETHERNET 14
#define HEADER_LENGTH_IPV4     20
#define HEADER_LENGTH_INT      2
#define METADATA_LENGTH_INT    2

// 流表容量与索引位宽
#define N_FLOW        1024
#define FLOW_ID_BITS  10

typedef bit<9>  egressSpec_t;
typedef bit<48> macAddr_t;
typedef bit<16> etherType_t;
typedef bit<6>  dscp_t;
typedef bit<2>  ecn_t;
typedef bit<32> ip4Addr_t;
typedef bit<8>  protocol_t;
typedef bit<3>  flags_t;

typedef bit<8>                switchId_t;
typedef bit<8>                hopNum_t;
typedef bit<FLOW_ID_BITS>     flowId_t;
typedef bit<48>               timestamp_t;

const etherType_t TYPE_IPV4     = 16w0x0800;
const etherType_t TYPE_ARP      = 16w0x0806;  // 地址解析协议
const etherType_t TYPE_VLAN     = 16w0x8100;
const etherType_t TYPE_IPV6     = 16w0x86DD;
const etherType_t TYPE_LLDP     = 16w0x88CC;  // 链路层发现协议
const etherType_t TYPE_PROFINET = 16w0x8892;  // 工业以太网
const etherType_t TYPE_TT_INT   = 16w0x88B5;  // INT 域内的本地实验类型

const dscp_t DSCP_DEFAULT = 6w0b000000;  // 普通优先级
const dscp_t DSCP_CS1     = 6w0b001000;
const dscp_t DSCP_AF11    = 6w0b001010;
const dscp_t DSCP_EF      = 6w0b101110;

const ecn_t ECN_ZERO = 2w0b00;
const ecn_t ECN_CT   = 2w0b10;
const ecn_t ECN_CE   = 2w0b11;

const protocol_t PROTO_ICMP   = 8w0x01;
const protocol_t PROTO_IGMP   = 8w0x02;
const protocol_t PROTO_TCP    = 8w0x06;
const protocol_t PROTO_UDP    = 8w0x11;
const protocol_t PROTO_GRE    = 8w0x2F;
const protocol_t PROTO_OSPF   = 8w0x59;

const flags_t FLAGS_DF = 3w0b010;  // 不允许分片
const flags_t FLAGS_MF = 3w0b001;  // 有后续分片
const flags_t FLAGS_LF = 3w0b000;  // 不分片（最后一段）

header ethernet_t {
    macAddr_t   dstAddr;
    macAddr_t   srcAddr;
    etherType_t etherType;
}

header ipv4_t {
    bit<4>     version;
    bit<4>     ihl;
    dscp_t     dscp;
    ecn_t      ecn;
    bit<16>    totalLen;
    bit<16>    identification;
    flags_t    flags;
    bit<13>    fragOffset;
    bit<8>     ttl;
    protocol_t protocol;
    bit<16>    hdrChecksum;
    ip4Addr_t  srcAddr;
    ip4Addr_t  dstAddr;
}

// INT 头：count 记录已插入的 metadata 数量；init_ttl 保存
// 进入 INT 域时数据包的初始 TTL，用于计算每跳的 hop_num
header int_header_t {
    bit<8>   count;
    bit<8>   init_ttl;
}

// INT 元数据：每个 transit 节点向数据包追加 (switch_id, hop_num)
// hop_num = init_ttl - 当前 ipv4.ttl
header int_metadata_t {
    switchId_t  switch_id;
    hopNum_t    hop_num;
}

struct headers {
    ethernet_t                       ethernet;
    ipv4_t                           ipv4;
    int_header_t                     int_header;
    int_metadata_t[MAX_INT_METADATA] int_metadata;
}

#define INT_CLONE_FIELDS 1

struct metadata {
    @field_list(INT_CLONE_FIELDS)
    flowId_t     flow_num;            // 当前数据包所属流的索引
    @field_list(INT_CLONE_FIELDS)
    bool         flow_matched;        // 已通过流表取得有效索引
    @field_list(INT_CLONE_FIELDS)
    timestamp_t  ingress_timestamp;   // 原报文的入向时间戳
    @field_list(INT_CLONE_FIELDS)
    bit<8>       forwarded_ttl;        // 原报文经过 Sink 转发后的 TTL
    bit<8>       int_metadata_count;  // parser 中递减的剩余条目数
}

error {
    IntMetadataOverflow,
    MalformedIntHeader,
    UnexpectedIntCount
}

#endif  /* _HEADERS_P4_ */
