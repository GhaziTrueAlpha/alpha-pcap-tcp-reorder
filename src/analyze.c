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

static int add_pending_range(TcpStream *s, int64_t start, int64_t end) {
    size_t i = 0, j, removed;
    int64_t new_start = start, new_end = end;
    if (end <= start) {
        return 0;
    }
    while (i < s->pending_count && s->pending[i].end < start) {
        i++;
    }
    j = i;
    while (j < s->pending_count && s->pending[j].start <= new_end) {
        if (s->pending[j].start < new_start) {
            new_start = s->pending[j].start;
        }
        if (s->pending[j].end > new_end) {
            new_end = s->pending[j].end;
        }
        j++;
    }
    removed = j - i;
    if (removed == 0) {
        if (s->pending_count == s->pending_cap) {
            size_t next = s->pending_cap ? s->pending_cap * 2 : 8;
            SeqInterval *grown = realloc(s->pending, next * sizeof(*grown));
            if (!grown) {
                return -1;
            }
            s->pending = grown;
            s->pending_cap = next;
        }
        memmove(&s->pending[i + 1], &s->pending[i], (s->pending_count - i) * sizeof(SeqInterval));
        s->pending_count++;
    } else if (removed > 1) {
        memmove(&s->pending[i + 1], &s->pending[j], (s->pending_count - j) * sizeof(SeqInterval));
        s->pending_count -= removed - 1;
    }
    s->pending[i].start = new_start;
    s->pending[i].end = new_end;
    while (s->pending_count > 0 && s->pending[0].start <= s->delivered) {
        if (s->pending[0].end > s->delivered) {
            s->delivered = s->pending[0].end;
        }
        memmove(&s->pending[0], &s->pending[1], (s->pending_count - 1) * sizeof(SeqInterval));
        s->pending_count--;
    }
    return 0;
}

static int process_payload(TcpStream *s, uint32_t payload_seq, size_t len) {
    int64_t rel_start, rel_end, start, end, overlap = 0;
    uint32_t expected_mod = (uint32_t)(s->base_seq + (uint32_t)s->delivered);
    int32_t delta = (int32_t)(payload_seq - expected_mod);
    size_t i;
    if (len == 0) {
        return 0;
    }
    rel_start = s->delivered + (int64_t)delta;
    rel_end = rel_start + (int64_t)len;
    s->segments++;
    s->payload_bytes += (uint64_t)len;
    if (rel_end <= 0) {
        s->retransmissions++;
        s->retransmitted_bytes += (uint64_t)len;
        return 0;
    }
    start = rel_start;
    end = rel_end;
    if (start < 0) {
        start = 0;
    }
    if (start < s->delivered && end > start) {
        int64_t capped = end < s->delivered ? end : s->delivered;
        if (capped > start) {
            overlap += capped - start;
        }
    }
    {
        int64_t lo = start > s->delivered ? start : s->delivered;
        for (i = 0; i < s->pending_count; i++) {
            int64_t ilo = lo > s->pending[i].start ? lo : s->pending[i].start;
            int64_t ihi = end < s->pending[i].end ? end : s->pending[i].end;
            if (ihi > ilo) {
                overlap += ihi - ilo;
            }
        }
    }
    if (overlap > 0) {
        s->retransmissions++;
        s->retransmitted_bytes += (uint64_t)overlap;
    } else if (start > s->delivered) {
        s->out_of_order++;
    } else {
        s->in_order++;
    }
    if (end > s->delivered) {
        int64_t ins_start = start > s->delivered ? start : s->delivered;
        if (add_pending_range(s, ins_start, end) != 0) {
            return -1;
        }
    }
    return 0;
}

uint64_t stream_pending_bytes(const TcpStream *stream) {
    uint64_t total = 0;
    size_t i;
    for (i = 0; i < stream->pending_count; i++) {
        total += (uint64_t)(stream->pending[i].end - stream->pending[i].start);
    }
    return total;
}

int64_t stream_pending_span(const TcpStream *stream) {
    int64_t max_end;
    if (stream->pending_count == 0) {
        return 0;
    }
    max_end = stream->pending[stream->pending_count - 1].end;
    return max_end > stream->delivered ? max_end - stream->delivered : 0;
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
    if (stats->linktype == 1) {
        if (captured_len < 14) {
            stats->truncated_packets++;
            return 0;
        }
        ethertype = read_be16(frame + 12);
        offset = 14;
        while (ethertype == 0x8100 || ethertype == 0x88A8) {
            if (captured_len < offset + 4) {
                stats->truncated_packets++;
                return 0;
            }
            ethertype = read_be16(frame + offset + 2);
            offset += 4;
        }
        if (ethertype != 0x0800) {
            stats->ignored_packets++;
            return 0;
        }
    } else if (stats->linktype == 101) {
        offset = 0;
    } else if (stats->linktype == 113) {
        if (captured_len < 16) {
            stats->truncated_packets++;
            return 0;
        }
        if (read_be16(frame + 14) != 0x0800) {
            stats->ignored_packets++;
            return 0;
        }
        offset = 16;
    } else {
        stats->ignored_packets++;
        return 0;
    }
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
    if ((frag & 0x2000) != 0 || (frag & 0x1FFF) != 0) {
        stats->fragments_skipped++;
        return 0;
    }
    available = ip_len < (size_t)total_len ? ip_len : (size_t)total_len;
    if (available < ihl + 20) {
        stats->truncated_packets++;
        return 0;
    }
    if ((size_t)total_len > ip_len) {
        stats->truncated_packets++;
    }
    tcp_avail = available - ihl;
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
    {
        size_t captured_payload = tcp_avail - doff;
        if (captured_payload < payload_len) {
            payload_len = captured_payload;
        }
    }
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
    if (payload_len > 0) {
        uint32_t payload_seq = (flags & 0x02) ? seq + 1u : seq;
        if (!stream->initialized) {
            stream->base_seq = payload_seq;
            stream->initialized = 1;
        }
        if (process_payload(stream, payload_seq, payload_len) != 0) {
            set_error(stats, "out of memory growing reorder intervals");
            return -1;
        }
    }
    return 0;
}

int capture_stats_load_pcap(CaptureStats *stats, const char *path) {
    FILE *file;
    uint8_t header[24];
    uint8_t *packet = NULL;
    size_t packet_cap = 0;
    int big_endian = 0, nano = 0, result = -1;
    uint32_t linktype;
    capture_stats_init(stats, 0);
    file = fopen(path, "rb");
    if (!file) {
        set_error(stats, "cannot open PCAP file");
        return -1;
    }
    if (fread(header, 1, sizeof(header), file) != sizeof(header)) {
        set_error(stats, "truncated PCAP global header");
        goto done;
    }
    if (header[0] == 0xd4 && header[1] == 0xc3 && header[2] == 0xb2 && header[3] == 0xa1) {
        big_endian = 0;
        nano = 0;
    } else if (header[0] == 0x4d && header[1] == 0x3c && header[2] == 0xb2 && header[3] == 0xa1) {
        big_endian = 0;
        nano = 1;
    } else if (header[0] == 0xa1 && header[1] == 0xb2 && header[2] == 0xc3 && header[3] == 0xd4) {
        big_endian = 1;
        nano = 0;
    } else if (header[0] == 0xa1 && header[1] == 0xb2 && header[2] == 0x3c && header[3] == 0x4d) {
        big_endian = 1;
        nano = 1;
    } else if (header[0] == 0x0a && header[1] == 0x0d && header[2] == 0x0d && header[3] == 0x0a) {
        set_error(stats, "pcapng is not supported; convert with editcap -F pcap");
        goto done;
    } else {
        set_error(stats, "unrecognized capture file magic");
        goto done;
    }
    linktype = read_u32(header + 20, big_endian);
    if (linktype != 1 && linktype != 101 && linktype != 113) {
        set_error(stats, "unsupported PCAP linktype");
        goto done;
    }
    stats->linktype = linktype;
    for (;;) {
        uint8_t record[16];
        uint32_t ts_sec, ts_frac, incl_len, orig_len;
        int64_t ts_ns;
        size_t got = fread(record, 1, sizeof(record), file);
        if (got == 0) {
            result = 0;
            break;
        }
        if (got != sizeof(record)) {
            set_error(stats, "truncated PCAP record header");
            break;
        }
        ts_sec = read_u32(record, big_endian);
        ts_frac = read_u32(record + 4, big_endian);
        incl_len = read_u32(record + 8, big_endian);
        orig_len = read_u32(record + 12, big_endian);
        if (incl_len > 0x04000000u) {
            set_error(stats, "implausible PCAP record length");
            break;
        }
        if (orig_len < incl_len) {
            set_error(stats, "PCAP record captured length exceeds original length");
            break;
        }
        if (incl_len > packet_cap) {
            uint8_t *grown = realloc(packet, incl_len);
            if (!grown) {
                set_error(stats, "out of memory reading PCAP record");
                break;
            }
            packet = grown;
            packet_cap = incl_len;
        }
        if (incl_len > 0 && fread(packet, 1, incl_len, file) != incl_len) {
            set_error(stats, "truncated PCAP packet data");
            break;
        }
        ts_ns = (int64_t)ts_sec * 1000000000LL + (int64_t)ts_frac * (nano ? 1LL : 1000LL);
        if (capture_stats_feed_packet(stats, packet, incl_len, ts_ns) != 0) {
            set_error(stats, "out of memory while analyzing packets");
            break;
        }
    }
done:
    free(packet);
    fclose(file);
    return result;
}
