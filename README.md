# PCAP TCP Reorder Analyzer

> Debugging intermittent latency from a packet capture usually means opening Wireshark and manually eyeballing sequence numbers across many streams. This portable C analyzer reads classic PCAP files, unwraps 32-bit TCP sequence numbers, and reports retransmissions, out-of-order arrivals, and pending gap bytes per directional stream.

**Stack:** C

**Status:** v0.11.0 development checkpoint (2023-10-07)

## Recent checkpoints
- v0.6.0 (2022-09-24): Load classic PCAP global headers, record framing, and endian timestamp fields
- v0.7.0 (2023-06-10): Track TCP payload sequence progress with basic reorder and retransmit counters
- v0.8.0 (2023-06-12): document Render sorted per-stream text diagnostics and capture summary implementation notes in DEVLOG
- v0.9.0 (2023-06-16): expand Render sorted per-stream text diagnostics and capture summary implementation notes in DEVLOG
- v0.10.0 (2023-09-27): Render sorted per-stream text diagnostics and capture summary
- v0.11.0 (2023-10-07): tighten Add JSON output mode and fail-on-anomaly exit gate implementation notes in DEVLOG

## Next milestone
- v0.12.0: Add JSON output mode and fail-on-anomaly exit gate
