#include "analyze.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static uint16_t read_be16(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

static uint32_t read_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static uint32_t read_u32(const uint8_t *p, int big_endian) {
    if (big_endian) {
        return read_be32(p);
    }
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static void set_error(CaptureStats *stats, const char *message) {
    stats->error = 1;
    snprintf(stats->error_msg, sizeof(stats->error_msg), "%s", message);
}

static TcpStream *find_stream(CaptureStats *stats, uint32_t sip, uint32_t dip, uint16_t sport, uint16_t dport) {
    size_t i;
    TcpStream *stream;
    for (i = 0; i < stats->stream_count; i++) {
        stream = &stats->streams[i];
        if (stream->src_ip == sip && stream->dst_ip == dip && stream->src_port == sport && stream->dst_port == dport) {
            return stream;
        }
    }
    if (stats->stream_count == stats->stream_cap) {
        size_t next = stats->stream_cap ? stats->stream_cap * 2 : 16;
        TcpStream *grown = realloc(stats->streams, next * sizeof(*grown));
        if (!grown) {
            set_error(stats, "out of memory growing stream table");
            return NULL;
        }
        stats->streams = grown;
        stats->stream_cap = next;
    }
    stream = &stats->streams[stats->stream_count++];
    memset(stream, 0, sizeof(*stream));
    stream->src_ip = sip;
    stream->dst_ip = dip;
    stream->src_port = sport;
    stream->dst_port = dport;
    return stream;
}

int capture_stats_init(CaptureStats *stats, uint32_t linktype) {
    memset(stats, 0, sizeof(*stats));
    stats->linktype = linktype;
    return 0;
}

void capture_stats_free(CaptureStats *stats) {
    size_t i;
    if (!stats) {
        return;
    }
    for (i = 0; i < stats->stream_count; i++) {
        free(stats->streams[i].pending);
    }
    free(stats->streams);
    memset(stats, 0, sizeof(*stats));
}

int capture_stats_feed_packet(CaptureStats *stats, const uint8_t *frame, size_t captured_len, int64_t ts_ns) {
    const uint8_t *ip = NULL;
    size_t ip_len = 0, offset = 0;
    uint16_t ethertype = 0;
    size_t ihl = 0, doff = 0, tcp_avail = 0, payload_len = 0;
    uint16_t total_len = 0, frag = 0;
    uint32_t src_ip = 0, dst_ip = 0, seq = 0;
    uint16_t sport = 0, dport = 0;
    uint8_t flags = 0, tcp_header_len = 0;
    TcpStream *stream;
    size_t available;

    stats->packets_total++;
    if (!stats->have_ts) {
        stats->first_ts_ns = ts_ns;
        stats->have_ts = 1;
    }
    stats->last_ts_ns = ts_ns;
    if (!frame) {
        stats->ignored_packets++;
        return 0;
    }
    if (stats->linktype != 1) {
        stats->ignored_packets++;
        return 0;
    }
    if (captured_len < 14) {
        stats->truncated_packets++;
        return 0;
    }
    ethertype = read_be16(frame + 12);
    if (ethertype != 0x0800) {
        stats->ignored_packets++;
        return 0;
    }
    offset = 14;
    ip = frame + offset;
    ip_len = captured_len - offset;
    if (ip_len < 20) {
        stats->truncated_packets++;
        return 0;
    }
    if ((ip[0] >> 4) != 4) {
        stats->ignored_packets++;
        return 0;
    }
    ihl = (size_t)(ip[0] & 0x0F) * 4;
    total_len = read_be16(ip + 2);
    frag = read_be16(ip + 6);
    if (ihl < 20 || ip_len < ihl || total_len < ihl) {
        stats->truncated_packets++;
        return 0;
    }
    if (ip[9] != 6) {
        stats->ignored_packets++;
        return 0;
    }
    if (ip_len < ihl + 20) {
        stats->truncated_packets++;
        return 0;
    }
    tcp_avail = ip_len - ihl;
    src_ip = read_be32(ip + 12);
    dst_ip = read_be32(ip + 16);
    sport = read_be16(ip + ihl);
    dport = read_be16(ip + ihl + 2);
    seq = read_be32(ip + ihl + 4);
    tcp_header_len = ip[ihl + 12];
    doff = (size_t)(tcp_header_len >> 4) * 4;
    flags = ip[ihl + 13];
    if (doff < 20 || tcp_avail < doff || (size_t)total_len < ihl + doff) {
        stats->truncated_packets++;
        return 0;
    }
    payload_len = (size_t)total_len - ihl - doff;
    stats->packets_tcp++;
    stream = find_stream(stats, src_ip, dst_ip, sport, dport);
    if (!stream) {
        return -1;
    }
    stream->packets++;
    if (flags & 0x02) {
        stream->syn_packets++;
        if (!stream->initialized) {
            stream->base_seq = seq + 1u;
            stream->initialized = 1;
        } else if ((uint32_t)(seq + 1u) == stream->base_seq) {
            stream->syn_retransmits++;
        }
    }
    if (flags & 0x01) {
        stream->fin_packets++;
    }
    if (flags & 0x04) {
        stream->rst_packets++;
    }
    return 0;
}
