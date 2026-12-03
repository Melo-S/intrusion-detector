# System architecture

![Team Cache offline intrusion detection workflow](architecture.svg)

**Figure 1.** Offline packet processing and scenario evaluation, based on the implementation on `main` following PR #3 (`ae91355`). Dashed paths are optional; the dotted path represents packet counters independent of alert generation.

Our command line entry point (`cache_ids/__main__.py`) accepts one or more saved PCAP/PCAPNG paths and optional baseline and output arguments. `packets.py` uses Scapy's `PcapReader` to yield IP packets in capture order; packets without an IP layer are skipped. Each packet is normalized into a `PacketEvent` defined in `models.py`, containing a timestamp, source/destination addresses, IP version, transport protocol, ports where available and a flag for TCP SYN without ACK.

`runner.py` counts IP, IPv4, IPv6, TCP, UDP and initiating SYN packets while passing events to `RuleDetector`. Rules only consider initiating TCP SYNs with a destination port. The port scan rule groups by source and destination address; repeated SYN groups by source, destination and destination port; the optional rate rule groups by source address alone. Sliding windows for each group remove observations outside their configured duration. When a rule meets its threshold, it can emit an `Alert`; repeated threshold hits update the last-hit timestamp, suppressing repeated alerts until a sufficiently long gap between qualifying hits.

If `--baseline` is specified, the runner reads a separate normal capture (which may also be one of the analyzed files), computes its global average SYN rate for reporting and calculates the largest SYN burst from any individual source in a 10 second window. The CLI passes the peak to each capture's detector. The rate threshold is the greater of 30 and three times the peak, rounded up; for our normal capture this is 153. The other two rules use the configured default thresholds unless overridden.

The runner writes structured JSON and one row per alert in CSV, including a readable capture timestamp, rule, addresses, count, threshold and explanatory detail. `evaluate.py` reads JSON and compares alert types with the three known scenario labels. Missing or failed captures are flagged rather than counted as normal. An unreadable existing capture may be skipped; missing input paths or an unreadable baseline stop the CLI. Truncated files may return partial data with a Scapy warning.

Our detector does not perform live sniffing, active probing, packet blocking or payload signature inspection. Our original traffic generation and independent Wireshark verification are external to this pipeline. The diagram is also provided as editable Graphviz source (`architecture.dot`) and a PNG for slides.
