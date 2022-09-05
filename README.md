# PCAP TCP Reorder Analyzer

> Debugging intermittent latency from a packet capture usually means opening Wireshark and manually eyeballing sequence numbers across many streams. This portable C analyzer reads classic PCAP files, unwraps 32-bit TCP sequence numbers, and reports retransmissions, out-of-order arrivals, and pending gap bytes per directional stream.

**Stack:** C

**Status:** v0.5.0 development checkpoint (2022-09-05)

## Recent checkpoints
- v0.1.0 (2019-12-01): Initialize PCAP analyzer header, build targets, and CLI banner
- v0.2.0 (2019-12-04): clarify Decode Ethernet IPv4 TCP packets and count per-stream packets and flags implementation notes in DEVLOG
- v0.3.0 (2022-08-26): Decode Ethernet IPv4 TCP packets and count per-stream packets and flags
- v0.4.0 (2022-08-29): polish Load classic PCAP global headers, record framing, and endian timestamp fields implementation notes...
- v0.5.0 (2022-09-05): outline Load classic PCAP global headers, record framing, and endian timestamp fields implementation notes...

## Next milestone
- v0.6.0: Load classic PCAP global headers, record framing, and endian timestamp fields
