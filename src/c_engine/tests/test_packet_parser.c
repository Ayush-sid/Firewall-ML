#include "firewall.h"

#include <assert.h>
#include <arpa/inet.h>
#include <pcap/pcap.h>
#include <stdint.h>
#include <string.h>

#define IP_HEADER_LEN 20U
#define TCP_HEADER_LEN 20U
#define ETH_HEADER_LEN 14U
#define SLL_HEADER_LEN 16U
#define SLL2_HEADER_LEN 20U

static void put_be16(uint8_t *bytes, uint16_t value) {
    value = htons(value);
    memcpy(bytes, &value, sizeof(value));
}

static size_t make_ipv4_tcp(uint8_t *packet, size_t link_header_len) {
    uint8_t *ip = packet + link_header_len;
    ip[0] = 0x45;
    ip[9] = IPPROTO_TCP;
    put_be16(ip + 2, IP_HEADER_LEN + TCP_HEADER_LEN);
    assert(inet_pton(AF_INET, "192.0.2.10", ip + 12) == 1);
    assert(inet_pton(AF_INET, "198.51.100.20", ip + 16) == 1);

    uint8_t *tcp = ip + IP_HEADER_LEN;
    put_be16(tcp, 12345);
    put_be16(tcp + 2, 443);
    tcp[12] = 0x50;
    tcp[13] = 0x12;
    return link_header_len + IP_HEADER_LEN + TCP_HEADER_LEN;
}

static void assert_parsed(int link_type, const uint8_t *packet, size_t length) {
    packet_meta_t meta;
    assert(parse_packet(packet, (uint32_t)length, (uint32_t)length, link_type, &meta) == 0);
    assert(meta.protocol == IPPROTO_TCP);
    assert(meta.src_port == 12345);
    assert(meta.dst_port == 443);
    assert(meta.tcp_flags == 0x12);

    char src_ip[IP_STR_LEN];
    char dst_ip[IP_STR_LEN];
    ip_to_str(meta.src_ip, src_ip, sizeof(src_ip));
    ip_to_str(meta.dst_ip, dst_ip, sizeof(dst_ip));
    assert(strcmp(src_ip, "192.0.2.10") == 0);
    assert(strcmp(dst_ip, "198.51.100.20") == 0);
}

int main(void) {
    uint8_t packet[128] = {0};

    put_be16(packet + 12, 0x0800);
    size_t length = make_ipv4_tcp(packet, ETH_HEADER_LEN);
    assert_parsed(DLT_EN10MB, packet, length);

    memset(packet, 0, sizeof(packet));
    put_be16(packet + 14, 0x0800);
    length = make_ipv4_tcp(packet, SLL_HEADER_LEN);
    assert_parsed(DLT_LINUX_SLL, packet, length);

#ifdef DLT_LINUX_SLL2
    memset(packet, 0, sizeof(packet));
    put_be16(packet, 0x0800);
    length = make_ipv4_tcp(packet, SLL2_HEADER_LEN);
    assert_parsed(DLT_LINUX_SLL2, packet, length);
#endif

    return 0;
}
