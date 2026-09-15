# PCAP TCP Reorder Analyzer

> Debugging intermittent latency from a packet capture usually means opening Wireshark and manually eyeballing sequence numbers across many streams. This portable C analyzer reads classic PCAP files, unwraps 32-bit TCP sequence numbers, and reports retransmissions, out-of-order arrivals, and pending gap bytes per directional stream.

**Stack:** C

**Status:** v0.18.0 development checkpoint (2026-09-15)

## Recent checkpoints
- v0.13.0 (2024-12-20): summarize Support VLAN tags, Linux cooked and raw IPv4 linktypes, and fragment skipping implementation...
- v0.14.0 (2025-07-13): Support VLAN tags, Linux cooked and raw IPv4 linktypes, and fragment skipping
- v0.15.0 (2026-03-22): Add frame-builder tests for decoding, output ordering, and PCAP loading
- v0.16.0 (2026-03-28): outline Replace naive sequence checks with merged pending interval tracking and pending report fields...
- v0.17.0 (2026-09-07): Replace naive sequence checks with merged pending interval tracking and pending report fields
- v0.18.0 (2026-09-15): clarify Expand tests for gap fills, overlapping out-of-order batches, and pending byte ranges...

## Next milestone
- v0.19.0: Expand tests for gap fills, overlapping out-of-order batches, and pending byte ranges
