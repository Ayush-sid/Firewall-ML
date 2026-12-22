#include "firewall.h"

#include <arpa/inet.h>
#include <netinet/if_ether.h>
#include <netinet/ip.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>
#include <netinet/ip_icmp.h>
#include <pcap/pcap.h>
#include <stdio.h>
#include <string.h>

#define ETH_P_8021Q_TAG 0x8100
#define ETH_P_IP_PROTO  0x0800
#define SLL_HEADER_LEN  16U
#define SLL2_HEADER_LEN 20U

static uint16_t read_be16(const uint8_t *bytes) {
    uint16_t value;
    memcpy(&value, bytes, sizeof(value));
    return ntohs(value);
}

const char *protocol_to_str(uint8_t proto) {
    switch (proto) {
        case PROTO_TCP:
            return "TCP";
        case PROTO_UDP:
            return "UDP";
        case PROTO_ICMP:
            return "ICMP";
        default:
            return "OTHER";
    }
}

void ip_to_str(uint32_t ip_net_order, char *buf, size_t len) {
    struct in_addr addr;
    addr.s_addr = ip_net_order;
    if (inet_ntop(AF_INET, &addr, buf, (socklen_t)len) == NULL) {
        snprintf(buf, len, "0.0.0.0");
    }
}

int parse_packet(
    const uint8_t *packet,
    uint32_t caplen,
    uint32_t wirelen,
    int link_type,
    packet_meta_t *out
) {
    if (!packet || !out) {
        return -1;
    }

    memset(out, 0, sizeof(*out));
    out->packet_len = wirelen > 0 ? wirelen : caplen;

    uint16_t eth_type;
    uint32_t offset;
    if (link_type == DLT_EN10MB) {
        if (caplen < sizeof(struct ether_header)) {
            return -1;
        }
        const struct ether_header *eth = (const struct ether_header *)packet;
        eth_type = ntohs(eth->ether_type);
        offset = sizeof(struct ether_header);
    } else if (link_type == DLT_LINUX_SLL) {
        if (caplen < SLL_HEADER_LEN) {
            return -1;
        }
        eth_type = read_be16(packet + 14);
        offset = SLL_HEADER_LEN;
#ifdef DLT_LINUX_SLL2
    } else if (link_type == DLT_LINUX_SLL2) {
        if (caplen < SLL2_HEADER_LEN) {
            return -1;
        }
        eth_type = read_be16(packet);
        offset = SLL2_HEADER_LEN;
#endif
    } else {
        return -1;
    }

    /* Handle single 802.1Q VLAN tag if present */
    if (eth_type == ETH_P_8021Q_TAG) {
        if (caplen < offset + 4) {
            return -1;
        }
        eth_type = read_be16(packet + offset + 2);
        offset += 4;
    }

    /* MVP supports IPv4 only */
    if (eth_type != ETH_P_IP_PROTO) {
        return -1;
    }

    if (caplen < offset + sizeof(struct iphdr)) {
        return -1;
    }

    const struct iphdr *ip = (const struct iphdr *)(packet + offset);
    if (ip->version != 4 || ip->ihl < 5) {
        return -1;
    }

    uint32_t ip_hdr_len = (uint32_t)ip->ihl * 4U;
    if (caplen < offset + ip_hdr_len) {
        return -1;
    }

    out->src_ip = ip->saddr;
    out->dst_ip = ip->daddr;
    out->protocol = ip->protocol;
    offset += ip_hdr_len;

    if (ip->protocol == IPPROTO_TCP) {
        if (caplen < offset + sizeof(struct tcphdr)) {
            return 0; /* IPv4 parsed, L4 truncated */
        }
        const struct tcphdr *tcp = (const struct tcphdr *)(packet + offset);
        out->src_port = ntohs(tcp->source);
        out->dst_port = ntohs(tcp->dest);
        uint8_t flags = 0;
        if (tcp->fin) flags |= 0x01;
        if (tcp->syn) flags |= 0x02;
        if (tcp->rst) flags |= 0x04;
        if (tcp->ack) flags |= 0x10;
        out->tcp_flags = flags;
    } else if (ip->protocol == IPPROTO_UDP) {
        if (caplen < offset + sizeof(struct udphdr)) {
            return 0;
        }
        const struct udphdr *udp = (const struct udphdr *)(packet + offset);
        out->src_port = ntohs(udp->source);
        out->dst_port = ntohs(udp->dest);
    } else if (ip->protocol == IPPROTO_ICMP) {
        if (caplen < offset + sizeof(struct icmphdr)) {
            return 0;
        }
        const struct icmphdr *icmp = (const struct icmphdr *)(packet + offset);
        out->dst_port = (uint16_t)icmp->type;
    }

    return 0;
}
