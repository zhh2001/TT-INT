#ifndef _INGRESS_P4_
#define _INGRESS_P4_

#ifndef V1MODEL_VERSION
#define V1MODEL_VERSION 20200408
#endif

#include <core.p4>
#include <v1model.p4>

#include "global.p4"
#include "headers.p4"

control MyIngress(inout headers hdr,
                  inout metadata meta,
                  inout standard_metadata_t standard_metadata) {
    action drop() {
        mark_to_drop(standard_metadata);
    }

    action ipv4_forward(macAddr_t dstAddr, egressSpec_t port) {
        hdr.ethernet.srcAddr = hdr.ethernet.dstAddr;
        hdr.ethernet.dstAddr = dstAddr;
        standard_metadata.egress_spec = port;
        hdr.ipv4.ttl = hdr.ipv4.ttl - 1;
    }

    table ipv4_lpm {
        key = {
            hdr.ipv4.dstAddr: lpm;
        }
        actions = {
            ipv4_forward;
            drop;
            NoAction;
        }
        size = 1024;
        default_action = NoAction();
    }

    // 将 IPv4 源地址、目的地址和协议号映射到遥测寄存器索引
    action set_flow_num(flowId_t flow_num) {
        meta.flow_num = flow_num;
        meta.flow_matched = true;
    }

    table flow_id_table {
        key = {
            hdr.ipv4.srcAddr:  exact;
            hdr.ipv4.dstAddr:  exact;
            hdr.ipv4.protocol: exact;
        }
        actions = {
            set_flow_num;
            NoAction;
        }
        size = N_FLOW;
        const default_action = NoAction();
    }

#if INT_NODE_TYPE == INT_SOURCE_NODE
    const egressSpec_t SOURCE_HOST_PORT = 1;
    const egressSpec_t SOURCE_DOMAIN_PORT = 2;
    const bit<32> FLOW_DISCOVERY_SESSION = 101;
#endif

    apply {
        meta.flow_matched = false;
        if (hdr.ipv4.isValid()) {
            meta.ingress_timestamp = standard_metadata.ingress_global_timestamp;
#if INT_NODE_TYPE == INT_SOURCE_NODE
            bool eligible_for_int = hdr.ethernet.etherType == TYPE_IPV4
                && (hdr.ipv4.protocol == PROTO_TCP || hdr.ipv4.protocol == PROTO_UDP);
            flow_id_table.apply();
            // 为命中流表的 TCP/UDP 报文添加 INT 头，并保存减 TTL 前的值
            if (eligible_for_int && meta.flow_matched) {
                hdr.int_header.setValid();
                hdr.int_header.count    = 0;
                hdr.int_header.init_ttl = hdr.ipv4.ttl;
                hdr.ethernet.etherType  = TYPE_TT_INT;
                hdr.ipv4.totalLen       = hdr.ipv4.totalLen + HEADER_LENGTH_INT;
            }
#else
            if (hdr.int_header.isValid()) {
                flow_id_table.apply();
            }
#endif
            ipv4_lpm.apply();
#if INT_NODE_TYPE == INT_SOURCE_NODE
            // 只上报从主机侧进入 INT 域的流表未命中报文
            if (eligible_for_int && !meta.flow_matched
                    && standard_metadata.ingress_port == SOURCE_HOST_PORT
                    && standard_metadata.egress_spec == SOURCE_DOMAIN_PORT) {
                clone(CloneType.I2E, FLOW_DISCOVERY_SESSION);
            }
#endif
        }

#if INT_NODE_TYPE == INT_SINK_NODE
        // 克隆保留流索引、原报文的入向时间戳和转发后的 TTL
        if (standard_metadata.instance_type == 0 && hdr.int_header.isValid()) {
            meta.forwarded_ttl = hdr.ipv4.ttl;
            clone_preserving_field_list(CloneType.I2E, 105, INT_CLONE_FIELDS);
        }
#endif
    }
}

#endif  /* _INGRESS_P4_ */
