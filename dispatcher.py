"""Module registry and dispatch for IronStrike."""

import importlib
import traceback
from rich.console import Console

console = Console()

MODULE_MAP = {
    "portscan":      ("modules.portscan",       "run_portscan"),
    "servicedetect": ("modules.service_detect",  "run_service_detect"),
    "subdomain":     ("modules.subdomain",       "run_subdomain"),
    "dirbuster":     ("modules.dirbuster",       "run_dirbuster"),
    "waf":           ("modules.waf_detector",    "run_waf_detector"),
    "techdetect":    ("modules.tech_detect",     "run_tech_detect"),
    "ssl":           ("modules.ssl_analyzer",    "run_ssl_analyzer"),
    "vulnscan":      ("modules.vuln_scanner",    "run_vuln_scanner"),
    "httpmethods":   ("modules.http_methods",    "run_http_methods"),
    "dns":           ("modules.dns_enum",        "run_dns_enum"),
    "headers":       ("modules.headers",         "run_headers"),
    "cloudenum":     ("modules.cloud_enum",      "run_cloud_enum"),
}

MODULE_INFO = [
    ("portscan",      "TCP/SYN port scanner powered by nmap",                        "Reconnaissance"),
    ("servicedetect", "OS & service version detection via nmap + exploit search",     "Reconnaissance"),
    ("subdomain",     "Subdomain enumeration via DNS brute-force",                    "Reconnaissance"),
    ("dirbuster",     "Directory & file brute-force with smart 404 filtering",        "Reconnaissance"),
    ("waf",           "WAF/CDN detection — 7-method fingerprinting engine",           "Security Analysis"),
    ("techdetect",    "Technology stack fingerprinting (backend, CMS, libs)",         "Security Analysis"),
    ("ssl",           "SSL/TLS protocol, cipher & certificate analysis",              "Security Analysis"),
    ("vulnscan",      "CVE scanner — NVD API + Exploit-DB searchsploit + fallback",  "Security Analysis"),
    ("httpmethods",   "HTTP method enumeration with effect-verification",             "Security Analysis"),
    ("dns",           "Full DNS record enumeration & zone transfer test",             "Advanced"),
    ("headers",       "HTTP security headers audit with remediation advice",          "Advanced"),
    ("cloudenum",     "Cloud asset discovery (S3, Azure Blob, GCP buckets)",         "Advanced"),
]


def dispatch(module_name: str, config: dict, reports_dir: str, timestamp: str) -> bool:
    if module_name not in MODULE_MAP:
        console.print(f"[bold red]Unknown module:[/bold red] [yellow]{module_name}[/yellow]")
        console.print(f"[dim]Available: {', '.join(sorted(MODULE_MAP.keys()))}[/dim]")
        return False

    mod_path, func_name = MODULE_MAP[module_name]
    try:
        mod = importlib.import_module(mod_path)
        func = getattr(mod, func_name)
        result = func(config, reports_dir, timestamp)
        return result is not False
    except KeyboardInterrupt:
        console.print("\n[bold yellow]Scan interrupted by user[/bold yellow]")
        return False
    except Exception as exc:
        console.print(f"[bold red]Error in {module_name}:[/bold red] {exc}")
        traceback.print_exc()
        return False
