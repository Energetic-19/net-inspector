import ipaddress
import re
import socket
import subprocess
import time
from dataclasses import dataclass
import dns.exception
import dns.resolver
import httpx


@dataclass
class PingResult:
    target: str
    label: str
    reachable: bool
    packet_loss_pct: float
    avg_rtt_ms: float | None
    jitter_ms: float | None


@dataclass
class HopResult:
    hop_num: int
    ip_address: str
    rtt_ms: float | None
    status: str


@dataclass
class DnsBenchmarkResult:
    resolver_name: str
    resolver_ip: str
    domain: str
    record_type: str
    records: list[str]
    latency_ms: float
    status: str


@dataclass
class TcpPortResult:
    host: str
    port: int
    service: str
    is_open: bool
    latency_ms: float | None
    error: str | None = None


def get_default_gateway() -> str | None:
    """Detect the default IPv4 gateway on Linux via `ip route`."""
    try:
        output = subprocess.check_output(
            ["ip", "-4", "route", "show", "default"],
            text=True,
            stderr=subprocess.DEVNULL,
        )
        match = re.search(r"default via (\d+\.\d+\.\d+\.\d+)", output)
        return match.group(1) if match else None
    except (subprocess.SubprocessError, FileNotFoundError):
        return None


def get_local_ipv4() -> str:
    """Determine primary outbound local IPv4 address."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("1.1.1.1", 80))
            return s.getsockname()[0]
    except OSError:
        return "Unavailable"


def is_cgnat_ip(ip_str: str) -> bool:
    """Check if an IPv4 address falls within RFC 6598 Shared Address Space (100.64.0.0/10)."""
    try:
        addr = ipaddress.ip_address(ip_str)
        cgnat_net = ipaddress.ip_network("100.64.0.0/10")
        return addr in cgnat_net
    except ValueError:
        return False


def ping_host(target: str, label: str, count: int = 4) -> PingResult:
    """Run ICMP ping sweep and parse packet loss, average RTT, and jitter (mdev)."""
    try:
        proc = subprocess.run(
            ["ping", "-c", str(count), "-W", "2", target],
            capture_output=True,
            text=True,
            timeout=12,
        )
        output = proc.stdout

        loss_match = re.search(r"(\d+(?:\.\d+)?)% packet loss", output)
        loss_pct = float(loss_match.group(1)) if loss_match else 100.0

        rtt_match = re.search(
            r"rtt min/avg/max/mdev = [\d.]+/([\d.]+)/[\d.]+/([\d.]+) ms",
            output,
        )
        if rtt_match:
            avg_rtt = round(float(rtt_match.group(1)), 2)
            jitter = round(float(rtt_match.group(2)), 2)
        else:
            avg_rtt = None
            jitter = None

        return PingResult(
            target=target,
            label=label,
            reachable=loss_pct < 100.0,
            packet_loss_pct=loss_pct,
            avg_rtt_ms=avg_rtt,
            jitter_ms=jitter,
        )
    except (subprocess.SubprocessError, FileNotFoundError):
        return PingResult(
            target=target,
            label=label,
            reachable=False,
            packet_loss_pct=100.0,
            avg_rtt_ms=None,
            jitter_ms=None,
        )


def trace_route(target: str = "1.1.1.1", max_hops: int = 12) -> list[HopResult]:
    """Run an mtr-style hop-by-hop route trace using `traceroute` or `tracepath`."""
    hops: list[HopResult] = []
    try:
        proc = subprocess.run(
            ["traceroute", "-n", "-m", str(max_hops), "-w", "1", "-q", "1", target],
            capture_output=True,
            text=True,
            timeout=20,
        )
        for line in proc.stdout.splitlines()[1:]:
            line = line.strip()
            if not line:
                continue
            hop_match = re.match(r"^(\d+)\s+(.*)", line)
            if not hop_match:
                continue
            hop_num = int(hop_match.group(1))
            rest = hop_match.group(2)
            if rest.startswith("*"):
                hops.append(HopResult(hop_num=hop_num, ip_address="* * *", rtt_ms=None, status="ICMP Filtered / Timeout"))
            else:
                ip_match = re.search(r"(\d+\.\d+\.\d+\.\d+)", rest)
                rtt_match = re.search(r"([\d.]+)\s*ms", rest)
                ip_addr = ip_match.group(1) if ip_match else rest.split()[0]
                rtt_val = round(float(rtt_match.group(1)), 2) if rtt_match else None
                hops.append(HopResult(hop_num=hop_num, ip_address=ip_addr, rtt_ms=rtt_val, status="OK"))
        return hops
    except FileNotFoundError:
        # Fallback to Linux built-in `tracepath` if `traceroute` is not installed
        try:
            proc = subprocess.run(
                ["tracepath", "-n", "-m", str(max_hops), target],
                capture_output=True,
                text=True,
                timeout=20,
            )
            for line in proc.stdout.splitlines():
                m = re.match(r"^\s*(\d+):\s+(\S+)\s+([\d.]+)ms", line)
                if m:
                    hops.append(
                        HopResult(
                            hop_num=int(m.group(1)),
                            ip_address=m.group(2),
                            rtt_ms=round(float(m.group(3)), 2),
                            status="OK",
                        )
                    )
                elif re.match(r"^\s*(\d+):\s+no reply", line):
                    hm = re.match(r"^\s*(\d+):", line)
                    hops.append(
                        HopResult(
                            hop_num=int(hm.group(1)),
                            ip_address="* * *",
                            rtt_ms=None,
                            status="No Reply",
                        )
                    )
        except Exception:
            pass
    except subprocess.SubprocessError:
        pass
    return hops


def benchmark_dns_resolvers(
    domain: str = "github.com", record_type: str = "A"
) -> list[DnsBenchmarkResult]:
    """Compare DNS resolution speed and records across System, Cloudflare, Google, and Quad9."""
    system_resolver = dns.resolver.Resolver()
    system_ip = system_resolver.nameservers[0] if system_resolver.nameservers else "127.0.0.53"

    resolvers = [
        ("System / ISP DNS", system_ip),
        ("Cloudflare", "1.1.1.1"),
        ("Google Public DNS", "8.8.8.8"),
        ("Quad9", "9.9.9.9"),
    ]

    results: list[DnsBenchmarkResult] = []
    for name, ns_ip in resolvers:
        res = dns.resolver.Resolver(configure=False)
        res.nameservers = [ns_ip]
        res.lifetime = 3.0

        start = time.perf_counter()
        try:
            answers = res.resolve(domain, record_type)
            latency_ms = round((time.perf_counter() - start) * 1000, 2)
            records = sorted([rdata.to_text() for rdata in answers])
            results.append(
                DnsBenchmarkResult(
                    resolver_name=name,
                    resolver_ip=ns_ip,
                    domain=domain,
                    record_type=record_type,
                    records=records,
                    latency_ms=latency_ms,
                    status="OK",
                )
            )
        except dns.exception.Timeout:
            latency_ms = round((time.perf_counter() - start) * 1000, 2)
            results.append(
                DnsBenchmarkResult(
                    resolver_name=name,
                    resolver_ip=ns_ip,
                    domain=domain,
                    record_type=record_type,
                    records=[],
                    latency_ms=latency_ms,
                    status="TIMEOUT",
                )
            )
        except dns.exception.DNSException as exc:
            latency_ms = round((time.perf_counter() - start) * 1000, 2)
            results.append(
                DnsBenchmarkResult(
                    resolver_name=name,
                    resolver_ip=ns_ip,
                    domain=domain,
                    record_type=record_type,
                    records=[],
                    latency_ms=latency_ms,
                    status=exc.__class__.__name__,
                )
            )

    return results


def check_tcp_port(host: str, port: int, service: str, timeout: float = 3.0) -> TcpPortResult:
    """Measure TCP 3-way handshake latency and check if a port is open or filtered."""
    start = time.perf_counter()
    try:
        with socket.create_connection((host, port), timeout=timeout):
            latency_ms = round((time.perf_counter() - start) * 1000, 2)
            return TcpPortResult(
                host=host,
                port=port,
                service=service,
                is_open=True,
                latency_ms=latency_ms,
            )
    except TimeoutError:
        return TcpPortResult(
            host=host,
            port=port,
            service=service,
            is_open=False,
            latency_ms=None,
            error="Timeout / Filtered",
        )
    except OSError as exc:
        return TcpPortResult(
            host=host,
            port=port,
            service=service,
            is_open=False,
            latency_ms=None,
            error=exc.strerror or exc.__class__.__name__,
        )


def fetch_public_ip_info() -> dict:
    """Fetch external IPv4, ISP/ASN, and geolocation metadata over HTTPS with fallback."""
    headers = {"User-Agent": "net-inspector/1.0", "Accept": "application/json"}
    try:
        with httpx.Client(timeout=5.0, follow_redirects=True, headers=headers) as client:
            resp = client.get("https://ipwho.is")
            data = resp.json()
            if data.get("success"):
                conn = data.get("connection") or {}
                asn_num = conn.get("asn")
                asn_org = conn.get("org") or conn.get("isp") or ""
                return {
                    "query": data.get("ip", "Unavailable"),
                    "isp": conn.get("isp") or conn.get("org") or "Unknown",
                    "as": f"AS{asn_num} {asn_org}".strip() if asn_num else "Unknown",
                    "city": data.get("city") or "Unknown",
                    "regionName": data.get("region") or "Unknown",
                    "country": data.get("country") or "Unknown",
                }
    except Exception:
        pass

    try:
        with httpx.Client(timeout=5.0, follow_redirects=True, headers=headers) as client:
            resp = client.get("https://ipinfo.io")
            data = resp.json()
            if "ip" in data:
                org_str = data.get("org", "Unknown")
                parts = org_str.split(" ", 1)
                asn_str = parts[0] if parts[0].startswith("AS") else "Unknown"
                isp_str = parts[1] if len(parts) > 1 else org_str
                return {
                    "query": data.get("ip", "Unavailable"),
                    "isp": isp_str,
                    "as": asn_str,
                    "city": data.get("city") or "Unknown",
                    "regionName": data.get("region") or "Unknown",
                    "country": data.get("country") or "Unknown",
                }
    except Exception:
        pass

    return {
        "query": "Unavailable",
        "isp": "Unknown",
        "as": "Unknown",
        "city": "Unknown",
        "regionName": "Unknown",
        "country": "Unknown",
    }