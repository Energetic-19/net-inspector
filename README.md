# 🩺 Net-Inspector — ISP & NOC Network Diagnostics Console

An interactive Python CLI and network triage toolkit built for **ISP Support Technicians, NOC Analysts, and Systems Administrators** to isolate local LAN/gateway issues, upstream packet loss, DNS resolver failures, port blocks, and Carrier-Grade NAT (CGNAT) posture from a single terminal console.

---

## 📸 Console Telemetry Preview

![Automated 4-Stage Line Triage](docs/line-triage.png)
*Automated 4-stage ISP line triage checking local interface/gateway health, ISP/ASN identity, upstream transit packet loss, DNS resolution, and generating a NOC root-cause verdict.*

![Hop-by-Hop Path Trace](docs/path-trace.png)
*Hop-by-hop network path trace (`traceroute` / `tracepath`) pinpointing router and ISP transit latency.*

![TCP Service & Port Reachability](docs/dns-and-ports.png)
*TCP 3-way handshake port reachability scanner identifying open vs. filtered/timed-out service ports.*

---

## ✨ Key Features

* **Automated 4-Stage ISP Line Triage:** Evaluates local gateway reachability/jitter, public WAN IP & ASN metadata, local vs. international transit packet loss, and multi-resolver DNS health to output an actionable **`HEALTHY` / `WARNING` / `CRITICAL` NOC Verdict**.
* **Hop-by-Hop Path Trace (`traceroute` / `tracepath`):** Maps intermediate router hops and round-trip latency (`ms`) to isolate where packet loss or latency spikes occur.
* **Multi-Resolver DNS Benchmark & Record Inspector:** Compares resolution speed and answers (`A`, `AAAA`, `MX`, `NS`, `TXT`) across **System/ISP DNS**, **Cloudflare (`1.1.1.1`)**, **Google (`8.8.8.8`)**, and **Quad9 (`9.9.9.9`)** sorted by ascending latency.
* **TCP Service & Port Reachability Probe:** Measures TCP handshake RTT across common ports (`53`, `80`, `443`, `22`, `587`, `993`) or custom port lists to verify firewall/ONT port forwarding.
* **WAN IP, ASN & CGNAT Inspector:** Detects whether the outbound interface sits inside **RFC 6598 Shared Address Space (`100.64.0.0/10`)**—helping ISP support agents immediately identify Carrier-Grade NAT restrictions.
* **Ticket Diagnostic Bundle Export (`JSON`):** Exports full diagnostic telemetry into timestamped JSON bundles inside `exports/` ready to attach to customer support tickets.
* **Deterministic Unit Testing (`pytest`):** Covers RFC 6598 CGNAT detection and multi-layer NOC triage verdicts (gateway unreachable, WAN outage, ISP DNS failure, healthy line).

---

## 📂 Project Structure

```text
net-inspector/
├── docs/                   # Console telemetry screenshots
├── pyproject.toml          # Pytest configuration
├── requirements.txt        # Python dependencies (dnspython, httpx, rich, pytest)
├── src/
│   ├── __init__.py
│   ├── probes.py           # Gateway, ICMP ping, traceroute, DNS, TCP port & ASN probes
│   ├── triage.py           # Automated NOC root-cause diagnosis engine
│   └── cli.py              # Interactive Rich console menu & argparse CLI
└── tests/
    └── test_probes.py      # Unit tests for CGNAT detection & NOC triage verdicts
```

---

## 🚀 Quick Start

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

# Launch interactive NOC console
python -m src.cli

# Or run direct CLI subcommands
python -m src.cli triage
python -m src.cli trace --target 1.1.1.1
python -m src.cli dns --domain github.com --type A
python -m src.cli ports --host 8.8.8.8
python -m src.cli wan
```

---

## 🧪 Running Tests
```bash
pytest -v
```
