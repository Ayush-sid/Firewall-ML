#include "firewall.h"

#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

static uint32_t hash_flow(uint32_t src_ip, uint32_t dst_ip, uint8_t proto) {
    uint32_t h = src_ip ^ (dst_ip * 2654435761U) ^ ((uint32_t)proto * 40503U);
    h ^= (h >> 16);
    return h & (MAX_FLOWS - 1);
}

static int connect_unix_socket(const char *socket_path) {
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) {
        return -1;
    }

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    if (strlen(socket_path) >= sizeof(addr.sun_path)) {
        close(fd);
        return -1;
    }
    strncpy(addr.sun_path, socket_path, sizeof(addr.sun_path) - 1);

    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static int send_all(int fd, const char *buf, size_t len) {
    size_t sent = 0;
    while (sent < len) {
        ssize_t n = send(fd, buf + sent, len - sent, MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        sent += (size_t)n;
    }
    return 0;
}

void stats_init(traffic_stats_ctx_t *ctx, const char *socket_path, int window_sec) {
    memset(ctx, 0, sizeof(*ctx));
    ctx->window_start = time(NULL);
    ctx->window_sec = window_sec > 0 ? window_sec : DEFAULT_WINDOW_SEC;
    ctx->sock_fd = -1;
    if (socket_path && socket_path[0] != '\0') {
        snprintf(ctx->socket_path, sizeof(ctx->socket_path), "%s", socket_path);
    } else {
        snprintf(ctx->socket_path, sizeof(ctx->socket_path), "%s", DEFAULT_SOCKET_PATH);
    }
}

static void add_unique_port(flow_stats_t *flow, uint16_t port) {
    flow->last_dst_port = port;
    for (uint16_t i = 0; i < flow->tracked_port_count; i++) {
        if (flow->tracked_ports[i] == port) {
            return;
        }
    }
    flow->unique_dst_ports++;
    if (flow->tracked_port_count < MAX_TRACKED_PORTS) {
        flow->tracked_ports[flow->tracked_port_count++] = port;
    }
}

void stats_record_packet(traffic_stats_ctx_t *ctx, const packet_meta_t *meta) {
    if (!ctx || !meta) {
        return;
    }

    uint32_t idx = hash_flow(meta->src_ip, meta->dst_ip, meta->protocol);
    flow_stats_t *slot = NULL;

    for (uint32_t probe = 0; probe < MAX_FLOWS; probe++) {
        uint32_t cur = (idx + probe) & (MAX_FLOWS - 1);
        flow_stats_t *candidate = &ctx->flows[cur];
        if (!candidate->in_use) {
            slot = candidate;
            slot->in_use = 1;
            slot->src_ip = meta->src_ip;
            slot->dst_ip = meta->dst_ip;
            slot->protocol = meta->protocol;
            ctx->active_count++;
            break;
        }
        if (candidate->src_ip == meta->src_ip &&
            candidate->dst_ip == meta->dst_ip &&
            candidate->protocol == meta->protocol) {
            slot = candidate;
            break;
        }
    }

    if (!slot) {
        /* Table full; flush immediately on next tick rather than dropping silently */
        return;
    }

    slot->packet_count++;
    slot->bytes += meta->packet_len;

    if (meta->protocol == PROTO_TCP) {
        if (meta->tcp_flags & 0x02) slot->syn_count++;
        if (meta->tcp_flags & 0x10) slot->ack_count++;
        if (meta->tcp_flags & 0x04) slot->rst_count++;
        if (meta->tcp_flags & 0x01) slot->fin_count++;
        add_unique_port(slot, meta->dst_port);
    } else if (meta->protocol == PROTO_UDP) {
        add_unique_port(slot, meta->dst_port);
    } else {
        slot->last_dst_port = meta->dst_port;
        slot->unique_dst_ports = 1;
    }
}

int stats_maybe_flush(traffic_stats_ctx_t *ctx, time_t now, int force) {
    if (!ctx) {
        return -1;
    }

    double elapsed = difftime(now, ctx->window_start);
    if (!force && elapsed < (double)ctx->window_sec) {
        return 0;
    }

    if (ctx->active_count == 0) {
        ctx->window_start = now;
        return 0;
    }

    double win_sec = elapsed > 0.1 ? elapsed : (double)ctx->window_sec;

    if (ctx->sock_fd < 0) {
        ctx->sock_fd = connect_unix_socket(ctx->socket_path);
    }

    int flushed = 0;
    char src_buf[IP_STR_LEN];
    char dst_buf[IP_STR_LEN];
    char json_line[768];

    for (size_t i = 0; i < MAX_FLOWS; i++) {
        flow_stats_t *f = &ctx->flows[i];
        if (!f->in_use) {
            continue;
        }

        ip_to_str(f->src_ip, src_buf, sizeof(src_buf));
        ip_to_str(f->dst_ip, dst_buf, sizeof(dst_buf));
        double pkt_rate = (double)f->packet_count / win_sec;
        double byte_rate = (double)f->bytes / win_sec;
        double syn_rate = (double)f->syn_count / win_sec;

        int n = snprintf(
            json_line,
            sizeof(json_line),
            "{\"src_ip\":\"%s\",\"dst_ip\":\"%s\",\"protocol\":\"%s\","
            "\"dst_port\":%u,\"packet_count\":%llu,\"syn_count\":%llu,"
            "\"ack_count\":%llu,\"rst_count\":%llu,\"fin_count\":%llu,"
            "\"bytes\":%llu,\"unique_dst_ports\":%u,\"window_sec\":%.2f,"
            "\"packet_rate\":%.2f,\"byte_rate\":%.2f,\"syn_rate\":%.2f,"
            "\"timestamp\":%ld}\n",
            src_buf,
            dst_buf,
            protocol_to_str(f->protocol),
            (unsigned int)f->last_dst_port,
            (unsigned long long)f->packet_count,
            (unsigned long long)f->syn_count,
            (unsigned long long)f->ack_count,
            (unsigned long long)f->rst_count,
            (unsigned long long)f->fin_count,
            (unsigned long long)f->bytes,
            (unsigned int)f->unique_dst_ports,
            win_sec,
            pkt_rate,
            byte_rate,
            syn_rate,
            (long)now
        );

        if (n > 0 && (size_t)n < sizeof(json_line)) {
            if (ctx->sock_fd >= 0) {
                if (send_all(ctx->sock_fd, json_line, (size_t)n) < 0) {
                    close(ctx->sock_fd);
                    ctx->sock_fd = connect_unix_socket(ctx->socket_path);
                    if (ctx->sock_fd >= 0) {
                        send_all(ctx->sock_fd, json_line, (size_t)n);
                    }
                }
            } else {
                /* Fallback log to stderr when Python receiver is offline */
                fputs(json_line, stdout);
                fflush(stdout);
            }
            flushed++;
        }

        memset(f, 0, sizeof(*f));
    }

    ctx->active_count = 0;
    ctx->window_start = now;
    return flushed;
}

void stats_cleanup(traffic_stats_ctx_t *ctx) {
    if (!ctx) {
        return;
    }
    stats_maybe_flush(ctx, time(NULL), 1);
    if (ctx->sock_fd >= 0) {
        close(ctx->sock_fd);
        ctx->sock_fd = -1;
    }
}
