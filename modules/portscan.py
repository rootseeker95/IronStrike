"""Module 1: Port Scanner — nmap-powered implementation."""

import re
import time
from colorama import Fore, Style

# Ports with more than this many entries get collapsed into a "Not shown" summary
_SHOW_THRESHOLD = 10


def build_nmap_args(config: dict) -> str:
    mode = config.get("scan_mode", "normal")
    sudo = config.get("nmap_sudo", False)

    if config.get("nmap_args"):
        return config["nmap_args"]

    ports = config.get("ports", [])
    port_str = ",".join(str(p) for p in ports[:1000])

    if mode == "stealth":
        scan_type = "-sS -T2" if sudo else "-sT -T2"
        os_flag = "-O" if sudo else ""
        args = f"{scan_type} -sV {os_flag} -p {port_str}"

    elif mode == "normal":
        args = f"-sT -sV -T3 -p {port_str}"

    elif mode == "aggressive":
        scan_type = "-sS -T5" if sudo else "-sT -T5"
        os_flag = "-O" if sudo else ""
        args = f"{scan_type} -sV -A {os_flag} -p {port_str}"

    else:
        args = f"-sT -sV -T3 -p {port_str}"

    return args.strip()


def classify_port_risk(port: int, service: str) -> str:
    HIGH_RISK = {
        "telnet", "ftp", "msrpc", "netbios-ssn", "microsoft-ds", "vnc",
        "redis", "mongodb", "elasticsearch", "memcached", "rpcbind",
    }
    MEDIUM_RISK = {
        "smtp", "pop3", "imap", "ms-sql", "mysql", "postgresql", "oracle",
        "ms-wbt-server", "rdp",
    }
    svc = service.lower()
    if svc.startswith("ssl/"):
        svc = svc[4:]

    if svc in HIGH_RISK or port in {23, 21, 6379, 27017, 9200, 11211, 111, 135}:
        return "High"
    elif svc in MEDIUM_RISK or port in {25, 110, 143, 1433, 3306, 5432, 3389}:
        return "Medium"
    return "Low"


def _print_port_line(port: int, proto: str, state: str, service: str,
                     banner: str, risk: str = None) -> None:
    port_col = f"{port}/{proto}"

    if state == "open":
        state_color = Fore.GREEN
    elif state == "closed":
        state_color = Fore.RED
    else:
        state_color = Fore.YELLOW

    risk_part = ""
    if risk:
        risk_color = (
            Fore.RED if risk == "High" else
            Fore.YELLOW if risk == "Medium" else
            Fore.GREEN
        )
        risk_part = f"  [{risk_color}{risk} Risk{Style.RESET_ALL}]"

    banner_part = f"  {banner}" if banner else ""

    print(
        f"{port_col:<12}  "
        f"{state_color}{state:<10}{Style.RESET_ALL}  "
        f"{service:<20}"
        f"{banner_part}"
        f"{risk_part}"
    )


def run_portscan(config: dict, reports_dir: str, timestamp: str) -> None:
    try:
        import nmap
    except ImportError:
        from utils.output import print_error, print_section_header
        from utils.report import save_report
        from utils.validators import extract_domain
        target = config.get("target", "unknown")
        print_section_header("Port Scanner")
        print_error("SCAN", "python-nmap not installed. Run: pip install python-nmap")
        save_report("portscan", target, {"error": "python-nmap not installed"}, reports_dir, timestamp)
        return False

    from utils.output import (
        print_status, print_warning, print_error,
        print_section_header, print_success,
    )
    from utils.validators import extract_domain
    from utils.report import save_report

    target = config["target"]
    domain = extract_domain(target)

    print_section_header(f"Port Scanner — Target: {domain}")

    try:
        nm = nmap.PortScanner()
    except nmap.PortScannerError:
        print_error("SCAN", "nmap not found. Install nmap: sudo apt install nmap / brew install nmap")
        save_report("portscan", target, {"error": "nmap not installed"}, reports_dir, timestamp)
        return False

    nmap_args = build_nmap_args(config)
    port_count = len(config['ports'])
    ports = config['ports']
    if port_count <= 10:
        port_summary = ",".join(str(p) for p in ports)
    else:
        port_summary = f"Top {port_count} ports"
    display_args = re.sub(r"-p[\s,\d]+", f"-p [{port_summary}]", nmap_args)
    print_status("SCAN", f"Mode: {config['scan_mode']} | Args: {display_args}")
    print_status("SCAN", f"Scanning {port_count} ports on {domain}...")

    if config["scan_mode"] == "stealth" and not config.get("nmap_sudo"):
        print_warning("SCAN", "Stealth mode uses -sT (no sudo). For true SYN scan: set sudo true")

    start_time = time.time()

    try:
        nm.scan(hosts=domain, arguments=nmap_args)
    except Exception as e:
        print_error("SCAN", f"nmap scan failed: {e}")
        save_report("portscan", target, {"error": str(e)}, reports_dir, timestamp)
        return False

    elapsed = time.time() - start_time

    open_ports = []
    closed_ports = []
    filtered_ports = []
    os_fingerprint = {"os_guess": "Unknown", "accuracy": 0, "confidence": "None"}

    for host in nm.all_hosts():
        if "osmatch" in nm[host] and nm[host]["osmatch"]:
            best = nm[host]["osmatch"][0]
            os_fingerprint = {
                "os_guess": best.get("name", "Unknown"),
                "accuracy": int(best.get("accuracy", 0)),
                "confidence": (
                    "High" if int(best.get("accuracy", 0)) >= 90 else
                    "Medium" if int(best.get("accuracy", 0)) >= 70 else "Low"
                ),
                "os_family": (
                    best.get("osclass", [{}])[0].get("osfamily", "")
                    if best.get("osclass") else ""
                ),
            }

        for proto in nm[host].all_protocols():
            for port in sorted(nm[host][proto].keys()):
                port_data = nm[host][proto][port]
                state = port_data["state"]

                # SSL tunnel detection: prefer nmap's tunnel attribute, fall back to
                # well-known SSL ports (python-nmap doesn't always surface tunnel="ssl").
                _SSL_PORTS = {443, 8443, 993, 995, 465, 636, 990, 992, 4443, 8444}
                service = port_data.get("name", "unknown")
                is_ssl = port_data.get("tunnel") == "ssl" or port in _SSL_PORTS
                if is_ssl and not service.startswith("ssl/"):
                    service = f"ssl/{service}"

                product = port_data.get("product", "")
                version = port_data.get("version", "")
                extra = port_data.get("extrainfo", "")
                banner = " ".join(filter(None, [product, version, extra])).strip()

                entry = {
                    "port": port,
                    "protocol": proto,
                    "state": state,
                    "service": service,
                    "product": product,
                    "version": version,
                    "banner": banner,
                    "risk_level": classify_port_risk(port, service) if state == "open" else None,
                    "cpe": port_data.get("cpe", ""),
                }

                if state == "open":
                    open_ports.append(entry)
                elif state == "closed":
                    closed_ports.append(entry)
                else:
                    filtered_ports.append(entry)

    for p in open_ports:
        _print_port_line(p["port"], p["protocol"], p["state"],
                         p["service"], p["banner"], p["risk_level"])

    if 0 < len(closed_ports) <= _SHOW_THRESHOLD:
        for p in closed_ports:
            _print_port_line(p["port"], p["protocol"], p["state"], p["service"], "")

    if 0 < len(filtered_ports) <= _SHOW_THRESHOLD:
        for p in filtered_ports:
            _print_port_line(p["port"], p["protocol"], p["state"], p["service"], "")

    # "Not shown" summary — pulled directly from nmap's raw text output so it is
    # always accurate.  nmap groups same-state unreported ports in the XML under
    # a single element; python-nmap never surfaces those as individual entries,
    # so we can't count them ourselves — but the raw text always has the line.
    raw_output = nm.get_nmap_last_output()
    if isinstance(raw_output, bytes):
        raw_output = raw_output.decode("utf-8", errors="replace")
    not_shown_lines = [
        line.strip()
        for line in raw_output.splitlines()
        if line.strip().lower().startswith("not shown:")
    ]
    if not_shown_lines:
        print(f"\n{not_shown_lines[0]}")

    print()

    if os_fingerprint["os_guess"] != "Unknown":
        print(
            f"{Fore.CYAN}[OS]{Style.RESET_ALL}    "
            f"{os_fingerprint['os_guess']} "
            f"(Accuracy: {os_fingerprint.get('accuracy', 0)}%, "
            f"Confidence: {os_fingerprint['confidence']})"
        )
    else:
        print_warning("OS", "OS detection not available (requires sudo or -O flag)")

    print_status(
        "STATS",
        f"{len(open_ports)} open | {len(closed_ports)} closed | "
        f"{len(filtered_ports)} filtered | Scan time: {elapsed:.1f}s",
    )

    results = {
        "engine": "nmap",
        "nmap_args": nmap_args,
        "target": target,
        "target_domain": domain,
        "scan_mode": config["scan_mode"],
        "os_fingerprint": os_fingerprint,
        "open_ports": open_ports,
        "summary": {
            "open_count": len(open_ports),
            "closed_count": len(closed_ports),
            "filtered_count": len(filtered_ports),
            "scan_duration_seconds": round(elapsed, 2),
        },
    }

    path = save_report("portscan", target, results, reports_dir, timestamp)
    print_success("REPORT", path)
