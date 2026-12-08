import argparse
import json
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path
from rich.console import Console
from rich.panel import Panel
from rich.prompt import Prompt
from rich.table import Table
from src.probes import (
    benchmark_dns_resolvers,
    check_tcp_port,
    fetch_public_ip_info,
    get_default_gateway,
    get_local_ipv4,
    is_cgnat_ip,
    ping_host,
    trace_route,
)
from src.triage import generate_triage_verdict

console = Console()
LAST_DIAGNOSTIC_BUNDLE: dict = {}


def print_banner() -> None:
    console.print(
        Panel.fit(
            "[bold white]Net-Inspector — ISP & NOC Network Diagnostics Console[/bold white]\n"
            "[dim]Line Triage • Hop-by-Hop Path Trace • Multi-Resolver DNS • Port & CGNAT Inspector[/dim]",
            border_style="cyan",
        )
    )


def format_ms(ms: float | None) -> str:
    if ms is None:
        return "[red]N/A[/red]"
    color = "green" if ms < 40 else ("yellow" if ms <= 180 else "red")
    return f"[{color}]{ms:.1f} ms[/{color}]"


def run_full_triage() -> None:
    global LAST_DIAGNOSTIC_BUNDLE
    with console.status("[bold cyan]Running 4-stage ISP line diagnostics...[/bold cyan]"):
        local_ip = get_local_ipv4()
        gateway_ip = get_default_gateway()
        ip_info = fetch_public_ip_info()

        gw_ping = ping_host(gateway_ip, "Default Gateway (Router / CPE)", count=4) if gateway_ip else None
        upstream_pings = [
            ping_host("1.1.1.1", "Cloudflare Anycast (Local JHB/CPT)", count=4),
            ping_host("8.8.8.8", "Google DNS (Upstream Transit)", count=4),
        ]
        dns_results = benchmark_dns_resolvers("github.com", "A")
        severity, diagnosis = generate_triage_verdict(gw_ping, upstream_pings, dns_results)

    # 1. Interface & WAN Identity Summary
    cgnat_flag = is_cgnat_ip(local_ip)
    nat_note = (
        "[yellow]RFC 6598 CGNAT Detected (100.64.0.0/10)[/yellow]"
        if cgnat_flag
        else "[green]Standard Private LAN / Direct WAN[/green]"
    )
    info_table = Table(title="1. Interface & ISP Circuit Identity", show_lines=True, expand=True)
    info_table.add_column("Parameter", style="cyan")
    info_table.add_column("Value", style="white")
    info_table.add_row("Local Interface IPv4", f"{local_ip} ({nat_note})")
    info_table.add_row("Default Gateway", gateway_ip or "[red]Not Detected[/red]")
    info_table.add_row("Public WAN IPv4", ip_info.get("query", "Unavailable"))
    info_table.add_row("ISP / ASN", f"{ip_info.get('isp', 'Unknown')} ({ip_info.get('as', 'Unknown')})")
    info_table.add_row("PoP / Geolocation", f"{ip_info.get('city', 'Unknown')}, {ip_info.get('country', 'Unknown')}")
    console.print(info_table)

    # 2. Gateway & Upstream ICMP Reachability
    ping_table = Table(title="2. Gateway & Upstream Latency / Packet Loss", show_lines=True, expand=True)
    ping_table.add_column("Target", style="cyan")
    ping_table.add_column("IP Address", style="blue")
    ping_table.add_column("Status", justify="center")
    ping_table.add_column("Loss %", justify="right")
    ping_table.add_column("Avg RTT", justify="right")
    ping_table.add_column("Jitter", justify="right")

    all_pings = ([gw_ping] if gw_ping else []) + upstream_pings
    for p in all_pings:
        badge = "[bold green]UP[/bold green]" if p.reachable else "[bold red]DOWN[/bold red]"
        loss_color = "green" if p.packet_loss_pct == 0 else ("yellow" if p.packet_loss_pct < 50 else "red")
        ping_table.add_row(
            p.label,
            p.target,
            badge,
            f"[{loss_color}]{p.packet_loss_pct:.0f}%[/{loss_color}]",
            format_ms(p.avg_rtt_ms),
            format_ms(p.jitter_ms),
        )
    console.print(ping_table)

    # 3. DNS Benchmark Table
    dns_table = Table(title="3. Multi-Resolver DNS Health (github.com)", show_lines=True, expand=True)
    dns_table.add_column("Resolver", style="cyan")
    dns_table.add_column("Nameserver IP", style="blue")
    dns_table.add_column("Status", justify="center")
    dns_table.add_column("Latency", justify="right")
    dns_table.add_column("Resolved Records", style="dim", overflow="fold")

    for d in sorted(dns_results, key=lambda x: x.latency_ms):
        st_badge = "[bold green]OK[/bold green]" if d.status == "OK" else f"[bold red]{d.status}[/bold red]"
        dns_table.add_row(
            d.resolver_name,
            d.resolver_ip,
            st_badge,
            format_ms(d.latency_ms),
            ", ".join(d.records) if d.records else "—",
        )
    console.print(dns_table)

    # 4. NOC Diagnosis Verdict Panel
    border = "green" if severity == "HEALTHY" else ("yellow" if severity == "WARNING" else "red")
    console.print(
        Panel(
            f"[bold]Severity:[/bold] [{border}]{severity}[/{border}]\n"
            f"[bold]NOC Verdict:[/bold] {diagnosis}",
            title="4. Automated NOC Triage Verdict",
            border_style=border,
        )
    )

    LAST_DIAGNOSTIC_BUNDLE = {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "local_ip": local_ip,
        "cgnat_detected": cgnat_flag,
        "default_gateway": gateway_ip,
        "public_ip_info": ip_info,
        "pings": [asdict(p) for p in all_pings],
        "dns_benchmark": [asdict(d) for d in dns_results],
        "triage": {"severity": severity, "diagnosis": diagnosis},
    }


def run_path_trace(target: str | None = None) -> None:
    dest = target or Prompt.ask("\n[bold cyan]Target host or IP for hop trace[/bold cyan]", default="1.1.1.1")
    with console.status(f"[bold cyan]Tracing network path to {dest}...[/bold cyan]"):
        hops = trace_route(dest, max_hops=12)

    if not hops:
        console.print("[yellow]No hop output returned (ensure `traceroute` or `tracepath` is installed).[/yellow]")
        return

    table = Table(title=f"Hop-by-Hop Path Trace -> {dest}", show_lines=True, expand=True)
    table.add_column("Hop", justify="right", style="cyan", no_wrap=True)
    table.add_column("Router / Hop IP", style="blue")
    table.add_column("RTT", justify="right")
    table.add_column("Status", style="dim")

    for h in hops:
        table.add_row(str(h.hop_num), h.ip_address, format_ms(h.rtt_ms), h.status)
    console.print(table)


def run_dns_inspector(domain: str | None = None, rtype: str | None = None) -> None:
    target_domain = domain or Prompt.ask("\n[bold cyan]Domain to query[/bold cyan]", default="afrihost.com")
    record_type = (rtype or Prompt.ask("DNS Record Type", choices=["A", "AAAA", "MX", "NS", "TXT"], default="A")).upper()

    with console.status(f"[bold cyan]Querying {record_type} records for {target_domain}...[/bold cyan]"):
        results = benchmark_dns_resolvers(target_domain, record_type)

    sorted_results = sorted(results, key=lambda r: r.latency_ms)
    table = Table(
        title=f"Multi-Resolver DNS Benchmark ({target_domain} [{record_type}])",
        show_lines=True,
        expand=True,
    )
    table.add_column("Resolver", style="cyan")
    table.add_column("Nameserver IP", style="blue")
    table.add_column("Status", justify="center")
    table.add_column("Latency", justify="right")
    table.add_column("Answers", style="dim", overflow="fold")

    for r in sorted_results:
        badge = "[bold green]OK[/bold green]" if r.status == "OK" else f"[bold red]{r.status}[/bold red]"
        table.add_row(
            r.resolver_name,
            r.resolver_ip,
            badge,
            format_ms(r.latency_ms),
            ", ".join(r.records) if r.records else "—",
        )
    console.print(table)


def run_port_probe(host: str | None = None) -> None:
    target_host = host or Prompt.ask("\n[bold cyan]Target host or IP for TCP port probe[/bold cyan]", default="1.1.1.1")
    ports_raw = Prompt.ask(
        "Ports to scan (comma-separated)",
        default="53,80,443,22,587,993",
    )
    service_map = {53: "DNS", 80: "HTTP", 443: "HTTPS", 22: "SSH", 587: "SMTP", 993: "IMAPS"}
    ports = [int(p.strip()) for p in ports_raw.split(",") if p.strip().isdigit()]

    results = []
    with console.status(f"[bold cyan]Probing TCP ports on {target_host}...[/bold cyan]"):
        for port in ports:
            results.append(check_tcp_port(target_host, port, service_map.get(port, "Custom")))

    table = Table(title=f"TCP Service & Port Reachability ({target_host})", show_lines=True, expand=True)
    table.add_column("Port", justify="right", style="cyan")
    table.add_column("Service", style="white")
    table.add_column("State", justify="center")
    table.add_column("Handshake RTT", justify="right")
    table.add_column("Notes", style="dim")

    for r in results:
        state = "[bold green]OPEN[/bold green]" if r.is_open else "[bold red]CLOSED / FILTERED[/bold red]"
        table.add_row(
            str(r.port),
            r.service,
            state,
            format_ms(r.latency_ms),
            r.error or "TCP 3-way handshake succeeded",
        )
    console.print(table)


def run_wan_asn_inspector() -> None:
    with console.status("[bold cyan]Querying WAN IP, ASN, and NAT posture...[/bold cyan]"):
        local_ip = get_local_ipv4()
        gw_ip = get_default_gateway()
        info = fetch_public_ip_info()

    cgnat = is_cgnat_ip(local_ip)
    table = Table(title="WAN IP, ASN & CGNAT Diagnostic Inspector", show_lines=True, expand=True)
    table.add_column("Attribute", style="cyan")
    table.add_column("Detected Value", style="white")
    table.add_row("Outbound Local IPv4", local_ip)
    table.add_row("Default Gateway IPv4", gw_ip or "Not Detected")
    table.add_row(
        "CGNAT Check (100.64.0.0/10)",
        "[yellow]YES — Behind Carrier-Grade NAT (port forwarding restricted)[/yellow]"
        if cgnat
        else "[green]NO — Standard RFC1918 LAN or Public WAN IP[/green]",
    )
    table.add_row("Public External IPv4", info.get("query", "Unavailable"))
    table.add_row("ISP / Carrier", info.get("isp", "Unknown"))
    table.add_row("Autonomous System (ASN)", info.get("as", "Unknown"))
    table.add_row("Region / City", f"{info.get('city', 'Unknown')}, {info.get('regionName', 'Unknown')}, {info.get('country', 'Unknown')}")
    console.print(table)


def export_ticket_bundle() -> None:
    if not LAST_DIAGNOSTIC_BUNDLE:
        console.print("[yellow]Running a quick line triage first to populate the ticket bundle...[/yellow]")
        run_full_triage()

    out_dir = Path("exports")
    out_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    target = out_dir / f"noc_diagnostic_bundle_{stamp}.json"
    target.write_text(json.dumps(LAST_DIAGNOSTIC_BUNDLE, indent=2), encoding="utf-8")
    console.print(f"[bold green]Ticket diagnostic bundle exported:[/bold green] {target}")


def interactive_menu() -> None:
    print_banner()
    has_selected = False

    while True:
        console.print("\n[bold]Select NOC Diagnostic Module:[/bold]")
        console.print("  [cyan]1[/cyan] - Automated 4-Stage Line Triage (Gateway, Transit, DNS & NOC Verdict)")
        console.print("  [cyan]2[/cyan] - Hop-by-Hop Path Trace (mtr / traceroute)")
        console.print("  [cyan]3[/cyan] - Multi-Resolver DNS Benchmark & Record Inspector (dig)")
        console.print("  [cyan]4[/cyan] - TCP Service & Port Reachability Probe")
        console.print("  [cyan]5[/cyan] - Public IP, ASN & CGNAT Inspector")
        console.print("  [cyan]6[/cyan] - Export Ticket Diagnostic Bundle (JSON)")
        console.print("  [cyan]0[/cyan] - Exit")

        choice = Prompt.ask("\nChoice", choices=["1", "2", "3", "4", "5", "6", "0"], default="1")

        if choice == "0":
            console.print("[dim]Session closed.[/dim]")
            break

        if has_selected:
            console.clear()
            print_banner()
        has_selected = True

        if choice == "1":
            run_full_triage()
        elif choice == "2":
            run_path_trace()
        elif choice == "3":
            run_dns_inspector()
        elif choice == "4":
            run_port_probe()
        elif choice == "5":
            run_wan_asn_inspector()
        elif choice == "6":
            export_ticket_bundle()


def main() -> None:
    parser = argparse.ArgumentParser(description="Net-Inspector — ISP & NOC Network Diagnostics Console")
    subparsers = parser.add_subparsers(dest="command", required=False)

    subparsers.add_parser("triage", help="Run full 4-stage ISP line triage")
    trace_p = subparsers.add_parser("trace", help="Run hop-by-hop path trace")
    trace_p.add_argument("--target", default="1.1.1.1", help="Destination IP or domain")

    dns_p = subparsers.add_parser("dns", help="Benchmark DNS resolvers")
    dns_p.add_argument("--domain", default="github.com", help="Domain to resolve")
    dns_p.add_argument("--type", default="A", help="Record type (A, AAAA, MX, NS, TXT)")

    port_p = subparsers.add_parser("ports", help="Probe TCP ports on target host")
    port_p.add_argument("--host", default="1.1.1.1", help="Target host or IP")

    subparsers.add_parser("wan", help="Inspect WAN IP, ASN, and CGNAT posture")

    args = parser.parse_args()
    if args.command is None:
        interactive_menu()
    elif args.command == "triage":
        run_full_triage()
    elif args.command == "trace":
        run_path_trace(args.target)
    elif args.command == "dns":
        run_dns_inspector(args.domain, args.type)
    elif args.command == "ports":
        run_port_probe(args.host)
    elif args.command == "wan":
        run_wan_asn_inspector()


if __name__ == "__main__":
    main()