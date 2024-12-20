# PCAP TCP Reorder Analyzer

> Debugging intermittent latency from a packet capture usually means opening Wireshark and manually eyeballing sequence numbers across many streams. This portable C analyzer reads classic PCAP files, unwraps 32-bit TCP sequence numbers, and reports retransmissions, out-of-order arrivals, and pending gap bytes per directional stream.

**Stack:** C

**Status:** v0.13.0 development checkpoint (2024-12-20)

## Recent checkpoints
- v0.8.0 (2023-06-12): document Render sorted per-stream text diagnostics and capture summary implementation notes in DEVLOG
- v0.9.0 (2023-06-16): expand Render sorted per-stream text diagnostics and capture summary implementation notes in DEVLOG
- v0.10.0 (2023-09-27): Render sorted per-stream text diagnostics and capture summary
- v0.11.0 (2023-10-07): tighten Add JSON output mode and fail-on-anomaly exit gate implementation notes in DEVLOG
- v0.12.0 (2024-12-17): Add JSON output mode and fail-on-anomaly exit gate
- v0.13.0 (2024-12-20): summarize Support VLAN tags, Linux cooked and raw IPv4 linktypes, and fragment skipping implementation...

## Next milestone
- v0.14.0: Support VLAN tags, Linux cooked and raw IPv4 linktypes, and fragment skipping
