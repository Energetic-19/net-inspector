from src.probes import DnsBenchmarkResult, PingResult


def generate_triage_verdict(
    gateway_ping: PingResult | None,
    upstream_pings: list[PingResult],
    dns_results: list[DnsBenchmarkResult],
) -> tuple[str, str]:
    """
    Analyze multi-layer probe results and return (severity_level, noc_diagnosis).
    Severity levels: HEALTHY, WARNING, CRITICAL
    """
    # 1. Local LAN / Router / ONT check
    if gateway_ping is None or not gateway_ping.reachable:
        return (
            "CRITICAL",
            "LAN / Gateway Unreachable: No default route or local router/ONT is not responding. Check Wi-Fi/Ethernet link or reboot CPE.",
        )

    if gateway_ping.packet_loss_pct > 0 or (gateway_ping.jitter_ms and gateway_ping.jitter_ms > 15.0):
        return (
            "WARNING",
            f"Local Wi-Fi / LAN Instability: {gateway_ping.packet_loss_pct}% packet loss or high jitter ({gateway_ping.jitter_ms} ms) to gateway {gateway_ping.target}. Test over Ethernet.",
        )

    # 2. Upstream ISP Transit check
    reachable_upstream = [p for p in upstream_pings if p.reachable]
    if not reachable_upstream:
        return (
            "CRITICAL",
            "WAN / Upstream Outage: Local gateway is reachable, but external ICMP transit failed. Possible PPPoE session drop or Fibre ONT LOS.",
        )

    avg_upstream_loss = sum(p.packet_loss_pct for p in upstream_pings) / len(upstream_pings)
    if avg_upstream_loss > 0:
        return (
            "WARNING",
            f"Upstream Packet Loss Detected ({avg_upstream_loss:.1f}% avg): Gateway is clean, indicating congestion or line noise beyond the local router.",
        )

    # 3. DNS Resolver check
    isp_dns = next((d for d in dns_results if "System" in d.resolver_name), None)
    public_ok = [d for d in dns_results if "System" not in d.resolver_name and d.status == "OK"]

    if isp_dns and isp_dns.status != "OK" and public_ok:
        return (
            "WARNING",
            f"ISP / Local DNS Failure ({isp_dns.status}): Upstream IP transit works, but system resolver ({isp_dns.resolver_ip}) failed. Switch DNS to 1.1.1.1 / 8.8.8.8.",
        )

    if not public_ok and (not isp_dns or isp_dns.status != "OK"):
        return (
            "CRITICAL",
            "Total DNS Resolution Failure: Port 53 UDP/TCP queries blocked or timing out across all resolvers.",
        )

    return (
        "HEALTHY",
        "Line Healthy: Local gateway, ISP upstream transit, and DNS resolution are operating within normal parameters.",
    )