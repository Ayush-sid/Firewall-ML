#include "firewall.h"

#include <pcap.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static volatile sig_atomic_t g_running = 1;
static pcap_t *g_pcap_handle = NULL;

typedef struct {
    traffic_stats_ctx_t *stats;
    int link_type;
} capture_ctx_t;

static void handle_signal(int sig) {
    (void)sig;
    g_running = 0;
    if (g_pcap_handle) {
        pcap_breakloop(g_pcap_handle);
    }
}

static void packet_callback(u_char *user, const struct pcap_pkthdr *hdr, const u_char *bytes) {
    capture_ctx_t *capture_ctx = (capture_ctx_t *)user;
    packet_meta_t meta;

    if (parse_packet(bytes, hdr->caplen, hdr->len, capture_ctx->link_type, &meta) == 0) {
        stats_record_packet(capture_ctx->stats, &meta);
    }
    stats_maybe_flush(capture_ctx->stats, time(NULL), 0);
}

static void print_usage(const char *prog) {
    fprintf(stderr,
            "Usage: %s [-i interface] [-r pcap_file] [-s socket_path] [-w window_sec] [-f bpf_filter] [-p]\n",
            prog);
}

int main(int argc, char *argv[]) {
    const char *iface = "lo";
    const char *pcap_file = NULL;
    const char *socket_path = DEFAULT_SOCKET_PATH;
    const char *bpf_filter = "ip";
    int window_sec = DEFAULT_WINDOW_SEC;
    int promisc = 0;

    int opt;
    while ((opt = getopt(argc, argv, "i:r:s:w:f:ph")) != -1) {
        switch (opt) {
            case 'i':
                iface = optarg;
                break;
            case 'r':
                pcap_file = optarg;
                break;
            case 's':
                socket_path = optarg;
                break;
            case 'w':
                window_sec = atoi(optarg);
                if (window_sec <= 0) window_sec = DEFAULT_WINDOW_SEC;
                break;
            case 'f':
                bpf_filter = optarg;
                break;
            case 'p':
                promisc = 1;
                break;
            case 'h':
            default:
                print_usage(argv[0]);
                return (opt == 'h') ? 0 : 1;
        }
    }

    char errbuf[PCAP_ERRBUF_SIZE];
    memset(errbuf, 0, sizeof(errbuf));

    if (pcap_file != NULL) {
        g_pcap_handle = pcap_open_offline(pcap_file, errbuf);
    } else {
        g_pcap_handle = pcap_open_live(iface, DEFAULT_SNAPLEN, promisc, 500, errbuf);
    }

    if (!g_pcap_handle) {
        fprintf(stderr, "[c_engine] Failed to open capture source: %s\n", errbuf);
        return 1;
    }

    int link_type = pcap_datalink(g_pcap_handle);
    if (link_type < 0) {
        fprintf(stderr, "[c_engine] Failed to get capture link type: %s\n",
                pcap_geterr(g_pcap_handle));
        pcap_close(g_pcap_handle);
        g_pcap_handle = NULL;
        return 1;
    }
#if defined(DLT_LINUX_SLL2)
    if (link_type != DLT_EN10MB && link_type != DLT_LINUX_SLL &&
        link_type != DLT_LINUX_SLL2) {
#else
    if (link_type != DLT_EN10MB && link_type != DLT_LINUX_SLL) {
#endif
        const char *link_name = pcap_datalink_val_to_name(link_type);
        fprintf(stderr, "[c_engine] Unsupported capture link type: %s (%d)\n",
                link_name ? link_name : "unknown", link_type);
        pcap_close(g_pcap_handle);
        g_pcap_handle = NULL;
        return 1;
    }

    if (bpf_filter && bpf_filter[0] != '\0') {
        struct bpf_program fp;
        if (pcap_compile(g_pcap_handle, &fp, bpf_filter, 1, PCAP_NETMASK_UNKNOWN) == 0) {
            if (pcap_setfilter(g_pcap_handle, &fp) != 0) {
                fprintf(stderr, "[c_engine] Warning: pcap_setfilter failed: %s\n",
                        pcap_geterr(g_pcap_handle));
            }
            pcap_freecode(&fp);
        } else {
            fprintf(stderr, "[c_engine] Warning: pcap_compile failed: %s\n",
                    pcap_geterr(g_pcap_handle));
        }
    }

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = handle_signal;
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);

    traffic_stats_ctx_t stats_ctx;
    stats_init(&stats_ctx, socket_path, window_sec);
    capture_ctx_t capture_ctx = {
        .stats = &stats_ctx,
        .link_type = link_type,
    };

    const char *link_name = pcap_datalink_val_to_name(link_type);
    fprintf(stderr, "[c_engine] Capturing from %s (link type %s) -> socket %s (window=%ds)\n",
            pcap_file ? pcap_file : iface,
            link_name ? link_name : "unknown",
            socket_path,
            window_sec);

    while (g_running) {
        int ret = pcap_dispatch(g_pcap_handle, 64, packet_callback, (u_char *)&capture_ctx);
        stats_maybe_flush(&stats_ctx, time(NULL), 0);
        if (ret == -2) {
            break; /* pcap_breakloop */
        }
        if (ret == 0 && pcap_file != NULL) {
            break; /* EOF on offline pcap */
        }
        if (ret < 0) {
            fprintf(stderr, "[c_engine] pcap_dispatch error: %s\n", pcap_geterr(g_pcap_handle));
            break;
        }
    }

    stats_cleanup(&stats_ctx);
    pcap_close(g_pcap_handle);
    g_pcap_handle = NULL;

    fprintf(stderr, "[c_engine] Shutdown complete.\n");
    return 0;
}
