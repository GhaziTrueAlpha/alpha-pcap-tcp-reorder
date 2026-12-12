#include "../src/analyze.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int failures = 0;

#define CHECK(cond, msg) do { if (!(cond)) { fprintf(stderr, "FAIL: %s (line %d)\n", msg, __LINE__); failures++; } } while (0)

static void put16(uint8_t *p, uint16_t value, int big_endian) {
    if (big_endian) {
        p[0] = (uint8_t)(value >> 8);
        p[1] = (uint8_t)value;
    } else {
        p[0] = (uint8_t)value;
        p[1] = (uint8_t)(value >> 8);
    }
}

static void put32(uint8_t *p, uint32_t value, int big_endian) {
    if (big_endian) {
        p[0] = (uint8_t)(value >> 24);
        p[1] = (uint8_t)(value >> 16);
        p[2] = (uint8_t)(value >> 8);
        p[3] = (uint8_t)value;
    } else {
        p[0] = (uint8_t)value;
        p[1] = (uint8_t)(value >> 8);
        p[2] = (uint8_t)(value >> 16);
        p[3] = (uint8_t)(value >> 24);
    }
}

static size_t build_eth_tcp(uint8_t *frame, uint16_t sport, uint16_t dport, uint32_t seq, uint8_t flags, const uint8_t *payload, size_t payload_len) {
    size_t total = 54 + payload_len;
    memset(frame, 0, total);
    frame[12] = 0x08;
    frame[13] = 0x00;
    frame[14] = 0x45;
    put16(frame + 16, (uint16_t)(20 + 20 + payload_len), 1);
    frame[14 + 8] = 64;
    frame[14 + 9] = 6;
    frame[14 + 12] = 10;
    frame[14 + 15] = 1;
    frame[14 + 16] = 10;
    frame[14 + 19] = 2;
    put16(frame + 34, sport, 1);
    put16(frame + 36, dport, 1);
    put32(frame + 38, seq, 1);
    frame[34 + 12] = 0x50;
    frame[34 + 13] = flags;
    if (payload && payload_len > 0) {
        memcpy(frame + 54, payload, payload_len);
    }
    return total;
}

static size_t build_ipv4_tcp(uint8_t *packet, uint16_t sport, uint16_t dport, uint32_t seq, uint8_t flags, const uint8_t *payload, size_t payload_len) {
    uint8_t temp[2048];
    size_t total = build_eth_tcp(temp, sport, dport, seq, flags, payload, payload_len);
    memcpy(packet, temp + 14, total - 14);
    return total - 14;
}

static void feed_segment(CaptureStats *stats, uint32_t seq, uint8_t flags, const char *payload) {
    uint8_t frame[2048];
    size_t len = build_eth_tcp(frame, 40000, 8080, seq, flags, (const uint8_t *)payload, payload ? strlen(payload) : 0);
    capture_stats_feed_packet(stats, frame, len, 1000000);
}

static void build_pcap_header(uint8_t *header, int big_endian, int nano, uint32_t linktype) {
    memset(header, 0, 24);
    if (big_endian) {
        header[0] = 0xa1;
        header[1] = 0xb2;
        header[2] = nano ? 0x3c : 0xc3;
        header[3] = nano ? 0x4d : 0xd4;
    } else {
        header[0] = nano ? 0x4d : 0xd4;
        header[1] = 0x3c;
        header[2] = 0xb2;
        header[3] = 0xa1;
    }
    put16(header + 4, 2, big_endian);
    put16(header + 6, 4, big_endian);
    put32(header + 20, linktype, big_endian);
}

static void write_pcap_one(const char *path, int big_endian, int nano, uint32_t linktype, const uint8_t *frame, size_t len) {
    FILE *file = fopen(path, "wb");
    uint8_t header[24], record[16];
    build_pcap_header(header, big_endian, nano, linktype);
    put32(record, 1, big_endian);
    put32(record + 4, nano ? 250u : 250000u, big_endian);
    put32(record + 8, (uint32_t)len, big_endian);
    put32(record + 12, (uint32_t)len, big_endian);
    fwrite(header, 1, sizeof(header), file);
    fwrite(record, 1, sizeof(record), file);
    fwrite(frame, 1, len, file);
    fclose(file);
}

static void test_in_order_and_flags(void) {
    CaptureStats stats;
    capture_stats_init(&stats, 1);
    feed_segment(&stats, 1000, 0x02, NULL);
    feed_segment(&stats, 1001, 0x18, "AAAA");
    feed_segment(&stats, 1005, 0x18, "BBBB");
    CHECK(stats.packets_total == 3, "three packets counted");
    CHECK(stats.packets_tcp == 3, "three TCP packets decoded");
    CHECK(stats.stream_count == 1, "one directional stream");
    CHECK(stats.streams[0].syn_packets == 1, "SYN counted");
    CHECK(stats.streams[0].segments == 2, "two payload segments");
    CHECK(stats.streams[0].in_order == 2, "both segments in order");
    CHECK(stats.streams[0].out_of_order == 0 && stats.streams[0].retransmissions == 0, "no anomalies in order");
    CHECK(stats.streams[0].payload_bytes == 8 && stats.streams[0].delivered == 8, "payload bytes and delivered bytes");
    capture_stats_free(&stats);
}

static void test_out_of_order_and_retransmission(void) {
    CaptureStats stats;
    capture_stats_init(&stats, 1);
    feed_segment(&stats, 1000, 0x02, NULL);
    feed_segment(&stats, 1001, 0x18, "AAAA");
    feed_segment(&stats, 1009, 0x18, "CCCC");
    feed_segment(&stats, 1001, 0x18, "AAAA");
    CHECK(stats.streams[0].in_order == 1, "first segment in order");
    CHECK(stats.streams[0].out_of_order == 1, "gap segment out of order");
    CHECK(stats.streams[0].retransmissions == 1, "replayed segment is a retransmission");
    CHECK(stats.streams[0].retransmitted_bytes == 4, "retransmitted byte count");
    CHECK(stats.streams[0].delivered == 4, "gap does not advance contiguous delivery");
    capture_stats_free(&stats);
}

static void test_link_layers_and_fragments(void) {
    uint8_t plain[512], vlan[520], sll[540], ip[512];
    size_t plen = build_eth_tcp(plain, 1234, 80, 1000, 0x02, NULL, 0);
    CaptureStats vlan_stats, sll_stats, raw_stats, frag_stats, tiny_stats;
    memcpy(vlan, plain, 12);
    vlan[12] = 0x81;
    vlan[13] = 0x00;
    vlan[14] = 0x00;
    vlan[15] = 0x01;
    vlan[16] = 0x08;
    vlan[17] = 0x00;
    memcpy(vlan + 18, plain + 14, plen - 14);
    capture_stats_init(&vlan_stats, 1);
    capture_stats_feed_packet(&vlan_stats, vlan, plen + 4, 1000);
    CHECK(vlan_stats.packets_tcp == 1, "VLAN-tagged IPv4 TCP decoded");
    capture_stats_free(&vlan_stats);

    memset(sll, 0, 16);
    sll[14] = 0x08;
    sll[15] = 0x00;
    memcpy(sll + 16, plain + 14, plen - 14);
    capture_stats_init(&sll_stats, 113);
    capture_stats_feed_packet(&sll_stats, sll, plen + 2, 1000);
    CHECK(sll_stats.packets_tcp == 1, "Linux cooked capture decoded");
    capture_stats_free(&sll_stats);

    {
        size_t ip_len = build_ipv4_tcp(ip, 1234, 80, 1000, 0x02, NULL, 0);
        capture_stats_init(&raw_stats, 101);
        capture_stats_feed_packet(&raw_stats, ip, ip_len, 1000);
        CHECK(raw_stats.packets_tcp == 1, "raw IPv4 linktype decoded");
        capture_stats_free(&raw_stats);
    }

    plain[14 + 6] = 0x20;
    plain[14 + 7] = 0x00;
    capture_stats_init(&frag_stats, 1);
    capture_stats_feed_packet(&frag_stats, plain, plen, 1000);
    CHECK(frag_stats.fragments_skipped == 1 && frag_stats.packets_tcp == 0, "fragmented IPv4 packet skipped");
    capture_stats_free(&frag_stats);

    capture_stats_init(&tiny_stats, 1);
    capture_stats_feed_packet(&tiny_stats, plain, 5, 1000);
    CHECK(tiny_stats.truncated_packets == 1, "short Ethernet frame counted as truncated");
    capture_stats_free(&tiny_stats);
}

static void test_pcap_loading(void) {
    uint8_t frame[256];
    size_t flen = build_eth_tcp(frame, 1000, 2000, 1000, 0x02, NULL, 0);
    const char *le_path = "test_le_micro_tmp.pcap";
    const char *be_path = "test_be_nano_tmp.pcap";
    CaptureStats stats;
    write_pcap_one(le_path, 0, 0, 1, frame, flen);
    CHECK(capture_stats_load_pcap(&stats, le_path) == 0, "load little-endian microsecond PCAP");
    CHECK(stats.packets_total == 1 && stats.packets_tcp == 1, "packet decoded from loaded PCAP");
    capture_stats_free(&stats);
    remove(le_path);
    write_pcap_one(be_path, 1, 1, 1, frame, flen);
    CHECK(capture_stats_load_pcap(&stats, be_path) == 0, "load big-endian nanosecond PCAP");
    CHECK(stats.packets_total == 1 && stats.packets_tcp == 1, "packet decoded from big-endian PCAP");
    capture_stats_free(&stats);
    remove(be_path);
}

static void test_pending_intervals_and_gap_fill(void) {
    CaptureStats stats;
    TcpStream *s;
    capture_stats_init(&stats, 1);
    feed_segment(&stats, 1000, 0x02, NULL);
    feed_segment(&stats, 1001, 0x18, "AAAA");
    feed_segment(&stats, 1009, 0x18, "CCCC");
    s = &stats.streams[0];
    CHECK(s->delivered == 4, "gap keeps delivered at four bytes");
    CHECK(stream_pending_bytes(s) == 4, "out-of-order bytes held as pending");
    CHECK(stream_pending_span(s) == 8, "pending span includes missing gap");
    feed_segment(&stats, 1005, 0x18, "BBBB");
    CHECK(s->delivered == 12 && stream_pending_bytes(s) == 0, "filling gap drains pending bytes");
    CHECK(s->in_order == 2 && s->out_of_order == 1, "gap fill counts as contiguous segment");
    feed_segment(&stats, 1009, 0x18, "CCCCDDDD");
    CHECK(s->retransmissions == 1 && s->retransmitted_bytes == 4, "partial overlap counts only duplicate bytes");
    CHECK(s->delivered == 16 && s->in_order == 2 && s->out_of_order == 1, "tail of overlapping segment advances delivery");
    CHECK(s->payload_bytes == 20, "payload byte total includes duplicates");
    capture_stats_free(&stats);
}

static void test_overlapping_ooo_segments_merge(void) {
    CaptureStats stats;
    TcpStream *s;
    capture_stats_init(&stats, 1);
    feed_segment(&stats, 1000, 0x02, NULL);
    feed_segment(&stats, 1001, 0x18, "AAAA");
    feed_segment(&stats, 1009, 0x18, "CCCC");
    feed_segment(&stats, 1013, 0x18, "DDDD");
    s = &stats.streams[0];
    CHECK(stream_pending_bytes(s) == 8 && stream_pending_span(s) == 12, "adjacent out-of-order ranges merge");
    feed_segment(&stats, 1009, 0x18, "CCCC");
    CHECK(s->retransmissions == 1 && s->retransmitted_bytes == 4 && s->out_of_order == 2, "duplicate out-of-order segment is a retransmission");
    feed_segment(&stats, 1005, 0x18, "BBBB");
    CHECK(s->delivered == 16 && stream_pending_bytes(s) == 0, "merged ranges drain when gap fills");
    CHECK(s->in_order == 2 && s->out_of_order == 2 && s->retransmissions == 1, "summary counters after merge");
    capture_stats_free(&stats);
}

static void test_sequence_wraparound(void) {
    CaptureStats stats;
    TcpStream *s;
    capture_stats_init(&stats, 1);
    feed_segment(&stats, 0xFFFFFFFEu, 0x02, NULL);
    feed_segment(&stats, 0xFFFFFFFFu, 0x18, "AAAA");
    feed_segment(&stats, 0x00000007u, 0x18, "CCCC");
    feed_segment(&stats, 0x00000003u, 0x18, "BBBB");
    s = &stats.streams[0];
    CHECK(s->delivered == 12 && stream_pending_bytes(s) == 0, "sequence numbers wrap across zero");
    CHECK(s->in_order == 2 && s->out_of_order == 1 && s->retransmissions == 0, "wraparound classify counters");
    capture_stats_free(&stats);
}

static void test_truncated_payload_bytes(void) {
    uint8_t frame[128];
    size_t full = build_eth_tcp(frame, 40000, 8080, 5000, 0x18, (const uint8_t *)"ABCDEFGH", 8);
    CaptureStats stats;
    capture_stats_init(&stats, 1);
    capture_stats_feed_packet(&stats, frame, 54 + 2, 1000);
    CHECK(stats.truncated_packets == 1, "snaplen truncation counted");
    CHECK(stats.packets_tcp == 1, "truncated packet still decoded");
    CHECK(stats.streams[0].payload_bytes == 2 && stats.streams[0].delivered == 2, "only captured payload bytes analyzed");
    CHECK(full == 62, "fixture frame includes full payload");
    capture_stats_free(&stats);
}

static void test_loader_rejections(void) {
    uint8_t header[24], record[16], byte = 0;
    CaptureStats stats;
    FILE *file;

    memset(header, 0, sizeof(header));
    header[0] = 0x0a;
    header[1] = 0x0d;
    header[2] = 0x0d;
    header[3] = 0x0a;
    file = fopen("test_pcapng_tmp.pcap", "wb");
    fwrite(header, 1, sizeof(header), file);
    fclose(file);
    CHECK(capture_stats_load_pcap(&stats, "test_pcapng_tmp.pcap") != 0 && strstr(stats.error_msg, "pcapng") != NULL, "pcapng capture rejected clearly");
    capture_stats_free(&stats);
    remove("test_pcapng_tmp.pcap");

    build_pcap_header(header, 0, 0, 999);
    file = fopen("test_linktype_tmp.pcap", "wb");
    fwrite(header, 1, sizeof(header), file);
    fclose(file);
    CHECK(capture_stats_load_pcap(&stats, "test_linktype_tmp.pcap") != 0 && strstr(stats.error_msg, "unsupported PCAP linktype") != NULL, "unsupported linktype rejected");
    capture_stats_free(&stats);
    remove("test_linktype_tmp.pcap");

    build_pcap_header(header, 0, 0, 1);
    file = fopen("test_shortrec_tmp.pcap", "wb");
    fwrite(header, 1, sizeof(header), file);
    fwrite("abcde", 1, 5, file);
    fclose(file);
    CHECK(capture_stats_load_pcap(&stats, "test_shortrec_tmp.pcap") != 0 && strstr(stats.error_msg, "truncated PCAP record header") != NULL, "short record header rejected");
    capture_stats_free(&stats);
    remove("test_shortrec_tmp.pcap");

    build_pcap_header(header, 0, 0, 1);
    put32(record, 1, 0);
    put32(record + 4, 0, 0);
    put32(record + 8, 1, 0);
    put32(record + 12, 0, 0);
    file = fopen("test_badlen_tmp.pcap", "wb");
    fwrite(header, 1, sizeof(header), file);
    fwrite(record, 1, sizeof(record), file);
    fwrite(&byte, 1, 1, file);
    fclose(file);
    CHECK(capture_stats_load_pcap(&stats, "test_badlen_tmp.pcap") != 0 && strstr(stats.error_msg, "exceeds original") != NULL, "captured length larger than original rejected");
    capture_stats_free(&stats);
    remove("test_badlen_tmp.pcap");
}

int main(void) {
    test_in_order_and_flags();
    test_out_of_order_and_retransmission();
    test_link_layers_and_fragments();
    test_pcap_loading();
    test_pending_intervals_and_gap_fill();
    test_overlapping_ooo_segments_merge();
    test_sequence_wraparound();
    test_truncated_payload_bytes();
    test_loader_rejections();
    if (failures == 0) {
        printf("test_analyze: all checks passed\n");
    }
    return failures ? 1 : 0;
}
