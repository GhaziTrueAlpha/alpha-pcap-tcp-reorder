#include "analyze.h"

#include <stdio.h>

int main(int argc, char **argv) {
    CaptureStats stats;
    if (argc < 2) {
        fprintf(stderr, "usage: pcap-reorder <capture.pcap>\n");
        return 2;
    }
    capture_stats_init(&stats, 0);
    if (capture_stats_load_pcap(&stats, argv[1]) != 0) {
        fprintf(stderr, "error: %s\n", stats.error_msg);
        capture_stats_free(&stats);
        return 2;
    }
    printf("Packets: %llu total, %llu IPv4/TCP, %llu ignored, %llu fragments skipped, %llu truncated\n",
           (unsigned long long)stats.packets_total, (unsigned long long)stats.packets_tcp,
           (unsigned long long)stats.ignored_packets, (unsigned long long)stats.fragments_skipped,
           (unsigned long long)stats.truncated_packets);
    printf("TCP streams: %zu\n", stats.stream_count);
    capture_stats_free(&stats);
    return 0;
}
