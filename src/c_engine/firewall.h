#ifndef AI_FIREWALL_H
#define AI_FIREWALL_H

#include <stdint.h>
#include <stddef.h>
#include <time.h>

#define MAX_FLOWS 4096
#define MAX_TRACKED_PORTS 128
#define IP_STR_LEN 16
#define PROTO_STR_LEN 8
#define DEFAULT_SOCKET_PATH "/tmp/ai_firewall.sock"
#define DEFAULT_WINDOW_SEC 5
#define DEFAULT_SNAPLEN 128

typedef enum {
    PROTO_OTHER = 0,
    PROTO_TCP = 6,
    PROTO_UDP = 17,
    PROTO_ICMP = 1
} l4_proto_t;

typedef struct {
    uint32_t src_ip;
    uint32_t dst_ip;
    uint16_t src_port;
    uint16_t dst_port;
    uint8_t protocol;
    uint8_t tcp_flags;
    uint32_t packet_len;
} packet_meta_t;

typedef struct {
    uint32_t src_ip;
    uint32_t dst_ip;
    uint8_t protocol;
    uint8_t in_use;

    uint64_t packet_count;
    uint64_t bytes;
    uint64_t syn_count;
    uint64_t ack_count;
    uint64_t rst_count;
    uint64_t fin_count;

    uint16_t last_dst_port;
    uint16_t tracked_ports[MAX_TRACKED_PORTS];
    uint16_t tracked_port_count;
    uint32_t unique_dst_ports;
} flow_stats_t;

typedef struct {
    flow_stats_t flows[MAX_FLOWS];
    size_t active_count;
    time_t window_start;
    int window_sec;
    int sock_fd;
    char socket_path[256];
} traffic_stats_ctx_t;

/* packet_parser.c */
int parse_packet(
    const uint8_t *packet,
    uint32_t caplen,
    uint32_t wirelen,
    int link_type,
    packet_meta_t *out
);
const char *protocol_to_str(uint8_t proto);
void ip_to_str(uint32_t ip_net_order, char *buf, size_t len);

/* traffic_stats.c */
void stats_init(traffic_stats_ctx_t *ctx, const char *socket_path, int window_sec);
void stats_record_packet(traffic_stats_ctx_t *ctx, const packet_meta_t *meta);
int stats_maybe_flush(traffic_stats_ctx_t *ctx, time_t now, int force);
void stats_cleanup(traffic_stats_ctx_t *ctx);

#endif /* AI_FIREWALL_H */
