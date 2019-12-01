#ifndef ANALYZE_H
#define ANALYZE_H

#include <stddef.h>
#include <stdint.h>

typedef struct {
    int64_t start;
    int64_t end;
} SeqInterval;

typedef struct {
    uint32_t src_ip;
    uint32_t dst_ip;
    uint16_t src_port;
    uint16_t dst_port;
    int initialized;
    uint32_t base_seq;
    int64_t delivered;
    uint64_t packets;
    uint64_t segments;
    uint64_t payload_bytes;
    uint64_t in_order;
    uint64_t out_of_order;
    uint64_t retransmissions;
    uint64_t retransmitted_bytes;
    uint64_t syn_packets;
    uint64_t syn_retransmits;
    uint64_t fin_packets;
    uint64_t rst_packets;
    SeqInterval *pending;
    size_t pending_count;
    size_t pending_cap;
} TcpStream;

typedef struct {
    uint32_t linktype;
    uint64_t packets_total;
    uint64_t packets_tcp;
    uint64_t ignored_packets;
    uint64_t fragments_skipped;
    uint64_t truncated_packets;
    int have_ts;
    int64_t first_ts_ns;
    int64_t last_ts_ns;
    TcpStream *streams;
    size_t stream_count;
    size_t stream_cap;
    int error;
    char error_msg[160];
} CaptureStats;

int capture_stats_init(CaptureStats *stats, uint32_t linktype);
void capture_stats_free(CaptureStats *stats);
int capture_stats_feed_packet(CaptureStats *stats, const uint8_t *frame, size_t captured_len, int64_t ts_ns);
int capture_stats_load_pcap(CaptureStats *stats, const char *path);
uint64_t stream_pending_bytes(const TcpStream *stream);
int64_t stream_pending_span(const TcpStream *stream);

#endif
