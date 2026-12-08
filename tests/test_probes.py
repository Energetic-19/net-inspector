from src.probes import DnsBenchmarkResult, PingResult, is_cgnat_ip
from src.triage import generate_triage_verdict


def test_is_cgnat_ip_identifies_rfc6598_range():
    assert is_cgnat_ip("100.64.0.1") is True
    assert is_cgnat_ip("100.127.255.254") is True
    assert is_cgnat_ip("192.168.1.1") is False
    assert is_cgnat_ip("8.8.8.8") is False


def test_triage_detects_unreachable_gateway():
    gw = PingResult("192.168.1.1", "Gateway", reachable=False, packet_loss_pct=100.0, avg_rtt_ms=None, jitter_ms=None)
    severity, verdict = generate_triage_verdict(gw, [], [])
    assert severity == "CRITICAL"
    assert "Gateway Unreachable" in verdict


def test_triage_detects_wan_outage_when_gateway_ok():
    gw = PingResult("192.168.1.1", "Gateway", reachable=True, packet_loss_pct=0.0, avg_rtt_ms=2.1, jitter_ms=0.4)
    up = [PingResult("1.1.1.1", "Cloudflare", reachable=False, packet_loss_pct=100.0, avg_rtt_ms=None, jitter_ms=None)]
    severity, verdict = generate_triage_verdict(gw, up, [])
    assert severity == "CRITICAL"
    assert "Upstream Outage" in verdict


def test_triage_detects_isp_dns_failure_with_healthy_public_dns():
    gw = PingResult("192.168.1.1", "Gateway", reachable=True, packet_loss_pct=0.0, avg_rtt_ms=2.0, jitter_ms=0.3)
    up = [PingResult("1.1.1.1", "Cloudflare", reachable=True, packet_loss_pct=0.0, avg_rtt_ms=14.2, jitter_ms=1.1)]
    dns_res = [
        DnsBenchmarkResult("System / ISP DNS", "192.168.1.1", "github.com", "A", [], 3000.0, "TIMEOUT"),
        DnsBenchmarkResult("Cloudflare", "1.1.1.1", "github.com", "A", ["140.82.121.4"], 15.4, "OK"),
    ]
    severity, verdict = generate_triage_verdict(gw, up, dns_res)
    assert severity == "WARNING"
    assert "ISP / Local DNS Failure" in verdict


def test_triage_healthy_line():
    gw = PingResult("192.168.1.1", "Gateway", reachable=True, packet_loss_pct=0.0, avg_rtt_ms=1.8, jitter_ms=0.2)
    up = [PingResult("1.1.1.1", "Cloudflare", reachable=True, packet_loss_pct=0.0, avg_rtt_ms=12.5, jitter_ms=0.9)]
    dns_res = [
        DnsBenchmarkResult("System / ISP DNS", "192.168.1.1", "github.com", "A", ["140.82.121.4"], 18.0, "OK"),
        DnsBenchmarkResult("Cloudflare", "1.1.1.1", "github.com", "A", ["140.82.121.4"], 14.0, "OK"),
    ]
    severity, verdict = generate_triage_verdict(gw, up, dns_res)
    assert severity == "HEALTHY"
    assert "Line Healthy" in verdict