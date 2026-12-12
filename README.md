# PCAP TCP Reorder Analyzer

Debugging intermittent latency from a packet capture usually means opening Wireshark and manually eyeballing sequence numbers across many streams. This portable C analyzer reads classic PCAP files, unwraps 32-bit TCP sequence numbers, and reports retransmissions, out-of-order arrivals, and pending gap bytes per directional stream.

**Stack:** C  
**Edition:** Public  
**Maintainer:** Alpha Insiders

## Features
- Parses little- or big-endian classic PCAP with microsecond or nanosecond timestamps
- Decodes Ethernet with VLAN stacks, raw IPv4, and Linux cooked captures while skipping IP fragments
- Tracks merged pending byte ranges so gap fills, overlaps, and wraparound are classified correctly

## Quick start
```bash
make && ./pcap-reorder capture.pcap [--json] [--fail-on-anomaly]
```

## Project layout
- `CHANGELOG.md`
- `LICENSE`
- `Makefile`
- `README.md`
- `VERSION`
- `docs/DEVLOG.md`
- `src/analyze.c`
- `src/analyze.h`
- `src/pcap_reorder.c`
- `tests/test_analyze.c`

## Versioning
This repository follows a versioned commit timeline: each commit in the history records a concrete milestone, starting from 0.1.0 up to v1.0.0. See `CHANGELOG.md` for the full release timeline.

## License
MIT © 2026 Alpha Insiders
