# 02 — Network inventory and exposure (Network+ practice)

**Owner verification: pending.** Use a private, isolated virtual network under your control; do not scan workplace, public or third-party networks.

1. Draw the approved topology: management host, Linux VM, Windows VM, virtual switch/router and lab subnet.
2. Record expected asset inventory, IP addresses, service ownership and permitted TCP ports.
3. Using authorized passive observation or an approved, narrowly scoped inventory tool on the isolated network, collect observed hosts and exposed TCP services. Document tool, collection scope, date and limitations.
4. Compare observed vs expected. Investigate unexpected devices, unexpected services and missing observations; distinguish a service exposure from a confirmed vulnerability.
5. Adjust only owned lab systems to the designated policy and repeat the exact collection scope.

**Deliverable:** labeled network diagram, expected/observed inventory, discrepancy table, service-owner notes, and repeatable before/after evidence. Missing hosts may be asleep, filtered or outside the observed scope.

Offline exercise: compare the fixture expected/observed hosts; identify the unexpected host and port, then edit an explicitly synthetic copy to model policy alignment.


## Packet and DNS investigation extension

1. Start with your own isolated capture or an approved inert training PCAP. Keep raw captures private.
2. Open it in Wireshark. Record the capture time range, endpoints, protocols, DNS request/response and one TCP conversation (or explicitly note no TCP). Explain what the capture supports and what it does not.
3. In a private working directory use Zeek's documented offline PCAP analysis (`zeek -r path/to/training.pcap LogAscii::use_json=T`). Inspect `conn.log` and `dns.log` together using the UID and both endpoints; multiple DNS records can belong to one connection. Do not replay packets or visit captured domains.
4. Compare a successful lookup and a failed lookup; a DNS error alone is not evidence of compromise. Record unmatched UIDs and collection limits.
5. Run the included fixture-only rehearsal: `python enterprise-security-lab/network_telemetry.py --out network-training.json` (new filename). It exercises the same join concept but does not parse packets or claim your capture was measured.

References: [Zeek quickstart](https://docs.zeek.org/en/current/quickstart.html), [Wireshark user guide](https://www.wireshark.org/docs/wsug_html_chunked/). Actual PCAP exercise and owner evidence remain pending.
