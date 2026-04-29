"""Module 3: Subdomain Finder — DNS brute-force with wildcard detection and HTTP probing."""

import re
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

import dns.resolver
import dns.exception
import requests
from colorama import Fore, Style


def detect_wildcard(domain: str, resolver: dns.resolver.Resolver) -> set:
    random_sub = f"{uuid.uuid4().hex[:12]}.{domain}"
    try:
        answers = resolver.resolve(random_sub, "A")
        wildcard_ips = {str(rdata) for rdata in answers}
        return wildcard_ips
    except Exception:
        return set()


def dns_bruteforce(
    domain: str,
    wordlist: list,
    resolver: dns.resolver.Resolver,
    threads: int,
    rate_limiter,
    wildcard_ips: set,
) -> dict:
    found = {}
    lock = threading.Lock()

    def check_subdomain(word: str):
        rate_limiter.acquire()
        fqdn = f"{word}.{domain}"
        try:
            answers = resolver.resolve(fqdn, "A")
            ips = [str(rdata) for rdata in answers]

            if wildcard_ips and set(ips).issubset(wildcard_ips):
                return

            with lock:
                found[fqdn] = {"ips": ips, "method": "dns_bruteforce"}
                print(
                    f"{Fore.GREEN}[FOUND]{Style.RESET_ALL}  "
                    f"{fqdn:<40} → {', '.join(ips):<20} [DNS]"
                )
        except (
            dns.resolver.NXDOMAIN,
            dns.resolver.NoAnswer,
            dns.resolver.NoNameservers,
            dns.exception.Timeout,
        ):
            pass
        except Exception:
            pass

    with ThreadPoolExecutor(max_workers=threads) as pool:
        pool.map(check_subdomain, wordlist)

    return found


def probe_http(subdomain: str, session, timeout: int) -> dict:
    result = {"http_status": None, "title": None, "server": None, "redirect": None}

    for scheme in ("https", "http"):
        try:
            url = f"{scheme}://{subdomain}"
            resp = session.get(url, timeout=timeout, allow_redirects=True)
            result["http_status"] = resp.status_code
            result["server"] = resp.headers.get("Server", "")

            try:
                from bs4 import BeautifulSoup
                soup = BeautifulSoup(resp.text[:10000], "lxml")
                title_tag = soup.find("title")
                if title_tag:
                    result["title"] = title_tag.get_text(strip=True)[:100]
            except Exception:
                pass

            final_url = resp.url
            if final_url not in (url, url + "/"):
                result["redirect"] = final_url

            return result
        except Exception:
            continue

    return result


def _passive_crtsh(domain: str, timeout: int) -> dict:
    url = f"https://crt.sh/?q=%.{domain}&output=json"
    try:
        resp = requests.get(url, timeout=timeout, headers={"Accept": "application/json"})
        if resp.status_code != 200:
            return {}
        data = resp.json()
        results = {}
        for entry in data:
            for name in entry.get("name_value", "").splitlines():
                name = name.strip().lstrip("*.")
                if name == domain:
                    continue
                if name.endswith(f".{domain}"):
                    if name not in results:
                        results[name] = "crt.sh"
        return results
    except Exception:
        return {}


def _passive_hackertarget(domain: str, timeout: int) -> dict:
    url = f"https://api.hackertarget.com/hostsearch/?q={domain}"
    try:
        resp = requests.get(url, timeout=timeout)
        if resp.status_code != 200:
            return {}
        text = resp.text.strip()
        if not text or any(k in text.lower()[:80] for k in ("error", "exceeded", "limit", "invalid")):
            return {}
        results = {}
        for line in text.splitlines():
            parts = line.split(",")
            if parts:
                sub = parts[0].strip()
                if sub.endswith(f".{domain}") or sub == domain:
                    if sub not in results:
                        results[sub] = "hackertarget"
        return results
    except Exception:
        return {}


def _passive_rapiddns(domain: str, timeout: int) -> dict:
    url = f"https://rapiddns.io/subdomain/{domain}?full=1"
    try:
        resp = requests.get(
            url, timeout=timeout,
            headers={"User-Agent": "Mozilla/5.0 (compatible; recon-scanner/1.0)"},
        )
        if resp.status_code != 200:
            return {}
        pattern = re.compile(
            r'(?<![a-zA-Z0-9._-])'
            r'([a-zA-Z0-9][a-zA-Z0-9-]+[a-zA-Z0-9]'
            r'(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?)*\.'
            + re.escape(domain) + r')'
            r'(?![a-zA-Z0-9._-])'
        )
        results = {}
        for sub in pattern.findall(resp.text):
            sub = sub.strip()
            if sub == domain:
                continue
            if sub not in results:
                results[sub] = "rapiddns"
        return results
    except Exception:
        return {}


def _passive_anubis(domain: str, timeout: int) -> dict:
    url = f"https://jldc.me/anubis/subdomains/{domain}"
    try:
        resp = requests.get(url, timeout=timeout)
        if resp.status_code != 200:
            return {}
        data = resp.json()
        results = {}
        for sub in data:
            sub = str(sub).strip()
            if sub.endswith(f".{domain}"):
                if sub not in results:
                    results[sub] = "anubis"
        return results
    except Exception:
        return {}


def passive_enum(domain: str, timeout: int, print_warning_fn) -> dict:
    combined = {}
    sources = [
        ("crt.sh",       _passive_crtsh),
        ("hackertarget", _passive_hackertarget),
        ("rapiddns",     _passive_rapiddns),
        ("anubis",       _passive_anubis),
    ]
    for name, fn in sources:
        try:
            effective_timeout = max(timeout, 15) if fn is _passive_crtsh else timeout
            results = fn(domain, effective_timeout)
            new_count = sum(1 for fqdn in results if fqdn not in combined)
            for fqdn, source in results.items():
                if fqdn not in combined:
                    combined[fqdn] = source
            print(
                f"  {Fore.CYAN}[PASSIVE]{Style.RESET_ALL} "
                f"{name:<14} → {new_count} subdomains"
            )
        except Exception as exc:
            print_warning_fn("PASSIVE", f"{name} failed ({exc}) — skipping")
    return combined


def dns_resolve_passive(
    source_map: dict,
    resolver: dns.resolver.Resolver,
    wildcard_ips: set,
    threads: int,
) -> dict:
    found = {}
    lock = threading.Lock()

    def resolve_one(item):
        fqdn, source = item
        try:
            answers = resolver.resolve(fqdn, "A")
            ips = [str(rdata) for rdata in answers]
            cdn_likely = bool(wildcard_ips and set(ips).issubset(wildcard_ips))
            with lock:
                found[fqdn] = {"ips": ips, "method": "passive_osint", "source": source, "cdn_likely": cdn_likely}
                tag = f"{Fore.YELLOW}[CDN?]{Style.RESET_ALL} " if cdn_likely else f"{Fore.GREEN}[FOUND]{Style.RESET_ALL}"
                print(
                    f"{tag}  "
                    f"{fqdn:<40} → {', '.join(ips):<20} [PASSIVE/{source}]"
                )
        except (
            dns.resolver.NXDOMAIN,
            dns.resolver.NoAnswer,
            dns.resolver.NoNameservers,
            dns.exception.Timeout,
        ):
            pass
        except Exception:
            pass

    with ThreadPoolExecutor(max_workers=threads) as pool:
        pool.map(resolve_one, source_map.items())

    return found


def run_subdomain(config: dict, reports_dir: str, timestamp: str) -> None:
    from utils.output import (
        print_status, print_warning, print_error,
        print_section_header, print_success,
    )
    from utils.validators import extract_domain
    from utils.report import save_report
    from utils.dns_client import build_resolver
    from utils.http_client import build_session
    from utils.rate_limiter import RateLimiter

    target = config["target"]
    domain = extract_domain(target)
    threads = config.get("threads", 20)
    timeout = config.get("timeout", 5)
    rate_limit = config.get("rate_limit", 10)

    print_section_header(f"Subdomain Enumeration — Target: {domain}")

    wordlist_path = Path(__file__).parent.parent / "wordlists" / "subdomains.txt"
    try:
        with open(wordlist_path, "r", encoding="utf-8") as f:
            wordlist = [line.strip() for line in f if line.strip()]
    except FileNotFoundError:
        print_error("SUBDOMAIN", f"Wordlist not found: {wordlist_path}")
        save_report("subdomain", target, {"error": "wordlist not found"}, reports_dir, timestamp)
        return False

    print_status("INFO", f"Loaded {len(wordlist)} words from wordlist")

    resolver = build_resolver(config)
    session = build_session(config)
    rate_limiter = RateLimiter(rate=rate_limit)

    print_status("INFO", "Checking for wildcard DNS...")
    wildcard_ips = detect_wildcard(domain, resolver)
    if wildcard_ips:
        print_warning(
            "WILDCARD",
            f"Wildcard DNS detected → {', '.join(wildcard_ips)} — filtering results",
        )
    else:
        print_status("INFO", "No wildcard DNS detected")

    print_status("PASSIVE", "Running passive OSINT enumeration...")
    passive_source_map = passive_enum(domain, timeout, print_warning)
    print_status("PASSIVE", f"{len(passive_source_map)} unique subdomains found passively")

    passive_resolved = {}
    if passive_source_map:
        print_status("PASSIVE", f"Resolving {len(passive_source_map)} passive subdomains via DNS...")
        passive_resolved = dns_resolve_passive(passive_source_map, resolver, wildcard_ips, threads)
        print_status("PASSIVE", f"{len(passive_resolved)} passive subdomains confirmed live")

    print_status("DNS", f"Brute-forcing {len(wordlist)} subdomains with {threads} threads...")
    start_time = time.time()

    brute_raw = dns_bruteforce(domain, wordlist, resolver, threads, rate_limiter, wildcard_ips)
    elapsed = time.time() - start_time

    found_raw = dict(passive_resolved)
    for fqdn, info in brute_raw.items():
        if fqdn not in found_raw:
            found_raw[fqdn] = info

    subdomains_list = []
    if found_raw:
        print_status("HTTP", f"Probing {len(found_raw)} discovered subdomains...")
        probe_lock = threading.Lock()

        def probe_one(item):
            fqdn, info = item
            probe_result = probe_http(fqdn, session, timeout)
            entry = {
                "subdomain": fqdn,
                "ips": info["ips"],
                "cnames": [],
                "discovery_method": info["method"],
                "source": info.get("source"),
                "http_status": probe_result.get("http_status"),
                "page_title": probe_result.get("title"),
                "server": probe_result.get("server"),
                "redirect": probe_result.get("redirect"),
            }
            if probe_result.get("http_status"):
                status = probe_result["http_status"]
                title = probe_result.get("title") or ""
                server = probe_result.get("server") or ""
                color = Fore.GREEN if status < 400 else Fore.YELLOW
                print(
                    f"  {fqdn:<40} "
                    f"{color}{status}{Style.RESET_ALL}   "
                    f'"{title[:30]}"   '
                    f"Server: {server[:25]}"
                )
            with probe_lock:
                subdomains_list.append(entry)

        with ThreadPoolExecutor(max_workers=min(threads, 10)) as pool:
            list(pool.map(probe_one, found_raw.items()))
    else:
        print_status("INFO", "No subdomains found")

    http_alive = sum(
        1 for s in subdomains_list
        if s.get("http_status") and s["http_status"] < 500
    )

    by_method: dict = {}
    for s in subdomains_list:
        m = s.get("discovery_method", "unknown")
        by_method[m] = by_method.get(m, 0) + 1

    print_status(
        "STATS",
        f"{len(subdomains_list)} subdomains found | "
        f"Passive: {len(passive_resolved)} | DNS: {len(brute_raw)} | "
        f"Brute-force time: {elapsed:.1f}s"
    )

    results = {
        "domain": domain,
        "wildcard_detected": bool(wildcard_ips),
        "wildcard_ips": list(wildcard_ips),
        "subdomains": subdomains_list,
        "summary": {
            "total_found": len(subdomains_list),
            "by_method": by_method,
            "http_alive": http_alive,
            "scan_duration_seconds": round(elapsed, 2),
        },
    }

    path = save_report("subdomain", target, results, reports_dir, timestamp)
    print_success("REPORT", path)
