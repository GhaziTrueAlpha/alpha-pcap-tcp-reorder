#include "analyze.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int compare_streams(const void *left, const void *right) {
    const TcpStream *a = *(const TcpStream *const *)left;
    const TcpStream *b = *(const TcpStream *const *)right;
    if (a->src_ip != b->src_ip) {
        return a->src_ip < b->src_ip ? -1 : 1;
    }
    if (a->dst_ip != b->dst_ip) {
        return a->dst_ip < b->dst_ip ? -1 : 1;
    }
    if (a->src_port != b->src_port) {
        return a->src_port < b->src_port ? -1 : 1;
    }
    if (a->dst_port != b->dst_port) {
        return a->dst_port < b->dst_port ? -1 : 1;
    }
    return 0;
}

static void format_ip(uint32_t ip, char *out, size_t cap) {
    snprintf(out, cap, "%u.%u.%u.%u", (ip >> 24) & 255u, (ip >> 16) & 255u, (ip >> 8) & 255u, ip & 255u);
}

static void print_json_string(const char *text) {
    const unsigned char *p;
    putchar('"');
    for (p = (const unsigned char *)text; *p; p++) {
        switch (*p) {
        case '"': fputs("\\\"", stdout); break;
        case '\\': fputs("\\\\", stdout); break;
        case '\n': fputs("\\n", stdout); break;
        case '\r': fputs("\\r", stdout); break;
        case '\t': fputs("\\t", stdout); break;
        default:
            if (*p < 0x20) {
                printf("\\u%04x", *p);
            } else {
                putchar(*p);
            }
        }
    }
    putchar('"');
}

static void render_text(const CaptureStats *stats, const char *path, TcpStream **ordered) {
    size_t i;
    printf("PCAP: %s\n", path);
    printf("Link type: %u\n", stats->linktype);
    if (stats->have_ts) {
        printf("Duration: %.3f s\n", (double)(stats->last_ts_ns - stats->first_ts_ns) / 1000000000.0);
    }
    printf("Packets: %llu total, %llu IPv4/TCP, %llu ignored, %llu fragments skipped, %llu truncated\n",
           (unsigned long long)stats->packets_total, (unsigned long long)stats->packets_tcp,
           (unsigned long long)stats->ignored_packets, (unsigned long long)stats->fragments_skipped,
           (unsigned long long)stats->truncated_packets);
    printf("TCP streams: %zu\n", stats->stream_count);
    for (i = 0; i < stats->stream_count; i++) {
        const TcpStream *s = ordered[i];
        char src[16], dst[16];
        format_ip(s->src_ip, src, sizeof(src));
        format_ip(s->dst_ip, dst, sizeof(dst));
        printf("  %s:%u -> %s:%u  packets=%llu segments=%llu payload=%llu B  in-order=%llu out-of-order=%llu retransmissions=%llu (%llu B)",
               src, (unsigned)s->src_port, dst, (unsigned)s->dst_port,
               (unsigned long long)s->packets, (unsigned long long)s->segments, (unsigned long long)s->payload_bytes,
               (unsigned long long)s->in_order, (unsigned long long)s->out_of_order,
               (unsigned long long)s->retransmissions, (unsigned long long)s->retransmitted_bytes);
        printf("  pending=%llu B", (unsigned long long)stream_pending_bytes(s));
        printf("\n");
    }
}

static void render_json(const CaptureStats *stats, const char *path, TcpStream **ordered) {
    size_t i;
    printf("{\n  \"file\": ");
    print_json_string(path);
    printf(",\n  \"linktype\": %u,\n", stats->linktype);
    printf("  \"packets\": {\"total\": %llu, \"ipv4_tcp\": %llu, \"ignored\": %llu, \"fragments_skipped\": %llu, \"truncated\": %llu},\n",
           (unsigned long long)stats->packets_total, (unsigned long long)stats->packets_tcp,
           (unsigned long long)stats->ignored_packets, (unsigned long long)stats->fragments_skipped,
           (unsigned long long)stats->truncated_packets);
    printf("  \"streams\": [");
    for (i = 0; i < stats->stream_count; i++) {
        const TcpStream *s = ordered[i];
        char src[16], dst[16];
        format_ip(s->src_ip, src, sizeof(src));
        format_ip(s->dst_ip, dst, sizeof(dst));
        if (i > 0) {
            printf(",");
        }
        printf("\n    {\"src\": \"%s\", \"src_port\": %u, \"dst\": \"%s\", \"dst_port\": %u, \"packets\": %llu, \"segments\": %llu, \"payload_bytes\": %llu, \"in_order\": %llu, \"out_of_order\": %llu, \"retransmissions\": %llu, \"retransmitted_bytes\": %llu",
               src, (unsigned)s->src_port, dst, (unsigned)s->dst_port,
               (unsigned long long)s->packets, (unsigned long long)s->segments, (unsigned long long)s->payload_bytes,
               (unsigned long long)s->in_order, (unsigned long long)s->out_of_order,
               (unsigned long long)s->retransmissions, (unsigned long long)s->retransmitted_bytes);
        printf(", \"pending_bytes\": %llu", (unsigned long long)stream_pending_bytes(s));
        printf(", \"syn\": %llu, \"fin\": %llu, \"rst\": %llu}",
               (unsigned long long)s->syn_packets, (unsigned long long)s->fin_packets, (unsigned long long)s->rst_packets);
    }
    if (stats->stream_count > 0) {
        printf("\n  ");
    }
    printf("]\n}\n");
}

static int run(const char *path, int json, int fail_on_anomaly) {
    CaptureStats stats;
    TcpStream **ordered = NULL;
    size_t i;
    uint64_t anomalies = 0;
    capture_stats_init(&stats, 0);
    if (capture_stats_load_pcap(&stats, path) != 0) {
        fprintf(stderr, "error: %s\n", stats.error_msg[0] ? stats.error_msg : "cannot read capture");
        capture_stats_free(&stats);
        return 2;
    }
    for (i = 0; i < stats.stream_count; i++) {
        anomalies += stats.streams[i].out_of_order + stats.streams[i].retransmissions;
    }
    if (stats.stream_count > 0) {
        ordered = malloc(stats.stream_count * sizeof(*ordered));
        if (!ordered) {
            fprintf(stderr, "error: out of memory\n");
            capture_stats_free(&stats);
            return 2;
        }
        for (i = 0; i < stats.stream_count; i++) {
            ordered[i] = &stats.streams[i];
        }
        qsort(ordered, stats.stream_count, sizeof(*ordered), compare_streams);
    }
    if (json) {
        render_json(&stats, path, ordered);
    } else {
        render_text(&stats, path, ordered);
    }
    free(ordered);
    capture_stats_free(&stats);
    return (fail_on_anomaly && anomalies > 0) ? 1 : 0;
}

static void usage(FILE *out) {
    fprintf(out, "Usage: pcap-reorder <capture.pcap> [--json] [--fail-on-anomaly]\n");
}

int main(int argc, char **argv) {
    const char *path = NULL;
    int json = 0, fail_on_anomaly = 0, i;
    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--json") == 0) {
            json = 1;
        } else if (strcmp(argv[i], "--fail-on-anomaly") == 0) {
            fail_on_anomaly = 1;
        } else if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            usage(stdout);
            return 0;
        } else if (argv[i][0] == '-') {
            fprintf(stderr, "error: unknown option: %s\n", argv[i]);
            usage(stderr);
            return 2;
        } else if (!path) {
            path = argv[i];
        } else {
            fprintf(stderr, "error: only one capture file is supported\n");
            usage(stderr);
            return 2;
        }
    }
    if (!path) {
        usage(stderr);
        return 2;
    }
    return run(path, json, fail_on_anomaly);
}
