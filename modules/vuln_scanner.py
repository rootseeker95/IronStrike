"""Module 8: CVE / vulnerability scanner — three-tier NVD API, Exploit-DB, and bundled JSON lookup."""

import csv
import json
import re
import subprocess
import time
from pathlib import Path
from urllib.parse import urlparse

import requests
from colorama import Fore, Style

from utils.apikeys import get_nvd_api_key
from utils.output import print_error, print_info, print_success, print_warning, print_header
from utils.report import save_report


def _load_bundled_cve_db() -> dict:
    path = Path(__file__).parent.parent / "wordlists" / "cve_db.json"
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return {}


def lookup_cves_bundled(product: str, version: str, db: dict) -> list:
    results = []
    product_lower = product.lower()
    for db_product, versions in db.items():
        if product_lower not in db_product.lower() and db_product.lower() not in product_lower:
            continue
        for db_ver, cves in versions.items():
            # Version prefix match: "2.4" matches "2.4.49", "2.4" matches "2.4"
            if version and not (db_ver.startswith(version) or version.startswith(db_ver)):
                continue
            for cve in cves:
                entry = dict(cve)
                entry["source"] = "bundled"
                entry.setdefault("published", "")
                results.append(entry)
    seen = {}
    for r in results:
        cid = r.get("id", "")
        if cid not in seen or r.get("cvss", 0) > seen[cid].get("cvss", 0):
            seen[cid] = r
    return sorted(seen.values(), key=lambda x: x.get("cvss", 0), reverse=True)


def _load_exploitdb_index() -> list:
    path = Path(__file__).parent.parent / "wordlists" / "exploitdb" / "files_exploits.csv"
    if not path.exists():
        return []
    rows = []
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            reader = csv.DictReader(f)
            for row in reader:
                rows.append(row)
    except Exception:
        return []
    return rows


def search_exploitdb(product: str, version: str, index: list) -> list:
    if not index:
        return []

    tokens = set()
    for tok in re.split(r"[\s/\-_]+", (product + " " + version).lower()):
        tok = tok.strip()
        if tok and len(tok) > 1:
            tokens.add(tok)

    scored = []
    for row in index:
        desc = row.get("description", "").lower()
        score = sum(1 for tok in tokens if tok in desc)
        if score >= 2:
            scored.append((score, row.get("date_published", ""), row))

    scored.sort(key=lambda x: (x[0], x[1]), reverse=True)

    results = []
    for score, date, row in scored[:10]:
        eid = row.get("id", "").strip()
        results.append({
            "id":       eid,
            "title":    row.get("description", ""),
            "type":     row.get("type", ""),
            "platform": row.get("platform", ""),
            "date":     date,
            "path":     row.get("file", ""),
            "url":      f"https://www.exploit-db.com/exploits/{eid}" if eid else "",
            "score":    score,
            "source":   "exploitdb",
        })
    return results


def query_nvd_api(product: str, version: str, api_key: str | None) -> list:
    url = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    keyword = product.strip() if not version.strip() else f"{product} {version}".strip()
    params = {"keywordSearch": keyword, "resultsPerPage": 20}
    headers = {}
    if api_key:
        headers["apiKey"] = api_key

    if not version.strip():
        print_info("NVD", f'Querying: "{product}" (no version - broad search)')
    else:
        print_info("NVD", f'Querying: "{product} {version}"')

    def _do_request():
        try:
            resp = requests.get(url, params=params, headers=headers, timeout=15)
            return resp
        except Exception:
            return None

    resp = _do_request()
    if resp is None:
        return []

    if resp.status_code == 403:
        print_warning("NVD", "Rate limited (403). Waiting 30s before retry...")
        time.sleep(30)
        resp = _do_request()
        if resp is None:
            return []

    if resp.status_code != 200:
        return []

    try:
        data = resp.json()
    except Exception:
        return []

    results = []
    for item in data.get("vulnerabilities", []):
        cve = item.get("cve", {})
        cve_id = cve.get("id", "")
        published = cve.get("published", "")

        desc = ""
        for d in cve.get("descriptions", []):
            if d.get("lang") == "en":
                desc = d.get("value", "")
                break

        cvss_score = 0.0
        severity = "UNKNOWN"
        metrics = cve.get("metrics", {})

        if metrics.get("cvssMetricV31"):
            m = metrics["cvssMetricV31"][0].get("cvssData", {})
            cvss_score = m.get("baseScore", 0.0)
            severity = m.get("baseSeverity", "UNKNOWN")
        elif metrics.get("cvssMetricV30"):
            m = metrics["cvssMetricV30"][0].get("cvssData", {})
            cvss_score = m.get("baseScore", 0.0)
            severity = m.get("baseSeverity", "UNKNOWN")
        elif metrics.get("cvssMetricV2"):
            m = metrics["cvssMetricV2"][0].get("cvssData", {})
            cvss_score = m.get("baseScore", 0.0)
            raw_sev = metrics["cvssMetricV2"][0].get("baseSeverity", "UNKNOWN")
            severity = raw_sev

        cpes = []
        for cfg in cve.get("configurations", []):
            for node in cfg.get("nodes", []):
                for cpe_match in node.get("cpeMatch", []):
                    cpe = cpe_match.get("criteria", "")
                    if cpe:
                        cpes.append(cpe)

        results.append({
            "id":        cve_id,
            "title":     desc[:200] if desc else cve_id,
            "severity":  severity.upper(),
            "cvss":      cvss_score,
            "url":       f"https://nvd.nist.gov/vuln/detail/{cve_id}",
            "cpes":      cpes[:5],
            "source":    "nvd_api",
            "published": published,
        })

    return sorted(results, key=lambda x: x.get("cvss", 0), reverse=True)


def _filter_nvd_results(results: list, product: str) -> list:
    product_lower = product.lower()
    filtered = []
    for cve in results:
        title_match = product_lower in cve.get("title", "").lower()
        cpe_match = any(
            product_lower in cpe.lower()
            for cpe in cve.get("cpes", [])
        )
        if title_match or cpe_match:
            filtered.append(cve)
    # If filtering removes everything, return original (better than nothing)
    return filtered if filtered else results


def _gather_technologies_from_reports(reports_dir: str, domain: str) -> list:
    technologies = []
    reports_path = Path(reports_dir)

    prefixes = ["service_detect", "servicedetect", "tech_detect", "techdetect", "portscan"]

    for prefix in prefixes:
        pattern = f"{prefix}_{domain}_*.json"
        matches = list(reports_path.glob(pattern))
        if not matches:
            domain_clean = domain.replace(".", "_")
            matches = list(reports_path.glob(f"{prefix}_{domain_clean}_*.json"))

        for fpath in sorted(matches, reverse=True)[:1]:
            try:
                with open(fpath, "r", encoding="utf-8") as f:
                    data = json.load(f)
                results = data.get("results", {})

                for svc in results.get("services", []):
                    name = svc.get("product", "") or svc.get("name", "")
                    version = svc.get("version", "")
                    if name:
                        technologies.append({"product": name, "version": version or ""})

                techs = results.get("technologies", [])
                if isinstance(techs, dict):
                    for cat, items in techs.items():
                        for t in (items if isinstance(items, list) else [items]):
                            if isinstance(t, dict):
                                technologies.append({
                                    "product": t.get("name", ""),
                                    "version": t.get("version", ""),
                                })
                            elif isinstance(t, str):
                                technologies.append({"product": t, "version": ""})
                elif isinstance(techs, list):
                    for t in techs:
                        if isinstance(t, dict):
                            technologies.append({
                                "product": t.get("name", ""),
                                "version": t.get("version", ""),
                            })

                for port_info in results.get("open_ports", []):
                    name = port_info.get("service", "") or port_info.get("product", "")
                    version = port_info.get("version", "")
                    if name and name not in ("unknown", "tcpwrapped"):
                        technologies.append({"product": name, "version": version or ""})

            except Exception:
                continue

    seen = set()
    unique = []
    for t in technologies:
        t["version"] = t.get("version") or ""
        key = (t["product"].lower().strip(), t["version"].strip())
        if key[0] and key not in seen:
            seen.add(key)
            unique.append(t)

    return unique


def _quick_inline_detect(config: dict) -> list:
    technologies = []
    target = config.get("target", "")
    parsed = urlparse(target if "://" in target else f"http://{target}")
    host = parsed.hostname or target

    try:
        resp = requests.get(
            target if target.startswith("http") else f"http://{target}",
            timeout=config.get("timeout", 5),
            allow_redirects=True,
        )
        server = resp.headers.get("Server", "")
        powered = resp.headers.get("X-Powered-By", "")
        x_aspnet = resp.headers.get("X-AspNet-Version", "")

        if server:
            m = re.match(r"([^/\s]+)(?:/(\S+))?", server)
            if m:
                technologies.append({"product": m.group(1), "version": m.group(2) or ""})

        if powered:
            m = re.match(r"([^/\s]+)(?:/(\S+))?", powered)
            if m:
                technologies.append({"product": m.group(1), "version": m.group(2) or ""})

        if x_aspnet:
            technologies.append({"product": "ASP.NET", "version": x_aspnet.strip()})

    except Exception:
        pass

    try:
        import shutil
        if shutil.which("nmap"):
            result = subprocess.run(
                ["nmap", "-sV", "--version-intensity", "3", "-p", "80,443,8080,8443,22,21,3306",
                 "-T3", "--open", host],
                capture_output=True, text=True, timeout=30,
            )
            for line in result.stdout.splitlines():
                m = re.search(r"open\s+\S+\s+([\w\-\.]+)\s+([\d\.]+)", line)
                if m:
                    technologies.append({"product": m.group(1), "version": m.group(2)})
                elif "open" in line.lower():
                    parts = line.split()
                    if len(parts) >= 4 and parts[1] == "open":
                        technologies.append({"product": parts[3], "version": ""})
    except Exception:
        pass

    seen = set()
    unique = []
    for t in technologies:
        t["version"] = t.get("version") or ""
        key = (t["product"].lower().strip(), t["version"].strip())
        if key[0] and key not in seen:
            seen.add(key)
            unique.append(t)

    return unique if unique else [{"product": "Unknown", "version": ""}]


def _severity_color(severity: str) -> str:
    s = severity.upper()
    if s == "CRITICAL":
        return Fore.RED
    if s == "HIGH":
        return Fore.YELLOW
    if s == "MEDIUM":
        return Fore.CYAN
    if s == "LOW":
        return Fore.GREEN
    return Style.RESET_ALL


def _cvss_to_severity(cvss: float) -> str:
    if cvss >= 9.0:
        return "CRITICAL"
    if cvss >= 7.0:
        return "HIGH"
    if cvss >= 4.0:
        return "MEDIUM"
    if cvss > 0:
        return "LOW"
    return "UNKNOWN"


def run_vuln_scanner(config: dict, reports_dir: str, timestamp: str) -> None:
    target = config.get("target", "")
    parsed = urlparse(target if "://" in target else f"http://{target}")
    domain = parsed.hostname or target.split("/")[0]

    print_header("Vulnerability Scanner  -  Three-Tier CVE Engine")
    print_info("VULN", f"Target: {target}")

    api_key = get_nvd_api_key() or config.get("nvd_api_key")
    if api_key:
        print_success("NVD", f"API key loaded ({api_key[:8]}...)")
    else:
        print_warning("NVD", "No API key  -  rate limited to 5 req/30s (run 'setup' to add one)")

    bundled_db = _load_bundled_cve_db()
    if bundled_db:
        print_success("DB", f"Bundled CVE database loaded ({len(bundled_db)} products)")
    else:
        print_warning("DB", "Bundled CVE database not found")

    edb_index = _load_exploitdb_index()
    if edb_index:
        print_success("EDB", f"Exploit-DB index loaded ({len(edb_index):,} exploits)")
    else:
        print_warning("EDB", "Exploit-DB index not found  -  run 'python setup_ironstrike.py' to download")

    print_info("VULN", "Loading technology data from prior scan reports...")
    technologies = _gather_technologies_from_reports(reports_dir, domain)

    if not technologies:
        print_warning("VULN", "No prior scan reports found  -  running quick inline detection")
        technologies = _quick_inline_detect(config)

    print_info("VULN", f"Technologies to scan: {len(technologies)}")
    for t in technologies:
        v = f" {t['version']}" if t.get("version") else ""
        print_info("VULN", f"  >> {t['product']}{v}")

    SKIP_PRODUCTS = {
        "http", "https", "ssl/http", "ssl", "tls", "tcp", "udp",
        "unknown", "tcpwrapped", "ftp", "ssh", "smtp", "pop3",
        "imap", "dns", "ntp", "snmp", "rdp", "vnc", "telnet",
    }
    filtered_technologies = []
    for t in technologies:
        p = t.get("product", "").strip()
        if not p:
            continue
        if p.lower() in SKIP_PRODUCTS or len(p) < 3:
            print_info("SKIP", f"{p} - not a scannable software product")
            continue
        filtered_technologies.append(t)
    technologies = filtered_technologies

    all_cves: list = []
    all_exploits: list = []
    tech_results = []
    nvd_delay = 0.6 if api_key else 6.0

    for tech in technologies:
        product = tech.get("product", "").strip()
        version = tech.get("version", "").strip()
        if not product:
            continue

        v_display = f" {version}" if version else ""
        print_info("SCAN", f"Scanning {product}{v_display}...")

        nvd_cves: list = []
        bundled_cves: list = []

        if api_key:
            nvd_results = query_nvd_api(product, version, api_key)
            if nvd_results and not version:
                nvd_results = _filter_nvd_results(nvd_results, product)
            if nvd_results:
                nvd_cves = nvd_results
                print_success("NVD", f"  {len(nvd_results)} CVEs from NVD API")
            else:
                print_info("NVD", "  No results from NVD API")
            print_info("NVD", f"Waiting {nvd_delay}s (rate limit)...")
            time.sleep(nvd_delay)

        if bundled_db:
            bundled_results = lookup_cves_bundled(product, version, bundled_db)
            if bundled_results:
                bundled_cves = bundled_results
                print_info("DB", f"  {len(bundled_results)} CVEs from bundled database")

        # Merge Tier 1 + Tier 3  -  NVD entry wins on duplicate CVE IDs
        merged: dict = {}
        for c in bundled_cves:
            merged[c.get("id", "")] = c
        for c in nvd_cves:
            merged[c.get("id", "")] = c
        cves = list(merged.values())

        exploits = search_exploitdb(product, version, edb_index)
        if exploits:
            print_success("EDB", f"  {len(exploits)} exploits found in Exploit-DB")

        tech_results.append({
            "product":  product,
            "version":  version,
            "cves":     cves,
            "exploits": exploits,
        })

        all_cves.extend(cves)
        all_exploits.extend(exploits)

    seen_cve: dict = {}
    for cve in all_cves:
        cid = cve.get("id", "")
        if cid not in seen_cve or cve.get("cvss", 0) > seen_cve[cid].get("cvss", 0):
            seen_cve[cid] = cve
    unique_cves = sorted(seen_cve.values(), key=lambda x: x.get("cvss", 0), reverse=True)

    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "UNKNOWN": 0}
    for cve in unique_cves:
        sev = cve.get("severity", "UNKNOWN").upper()
        if sev not in counts:
            sev = _cvss_to_severity(cve.get("cvss", 0))
        counts[sev] = counts.get(sev, 0) + 1

    cve_ids_with_exploits = {
        cve.get("id", "")
        for tech in tech_results
        if tech["exploits"]
        for cve in tech["cves"]
    }

    print_header("Vulnerability Summary")

    sev_rows = [
        ("CRITICAL", counts["CRITICAL"], Fore.RED),
        ("HIGH",     counts["HIGH"],     Fore.YELLOW),
        ("MEDIUM",   counts["MEDIUM"],   Fore.CYAN),
        ("LOW",      counts["LOW"],      Fore.GREEN),
    ]
    for label, count, color in sev_rows:
        bar = "|" * min(count, 40)
        print(f"  {color}{label:<10}{Style.RESET_ALL}  {count:>4}  {color}{bar}{Style.RESET_ALL}")

    print(f"  {'':->42}")
    print(f"  Total CVEs    : {len(unique_cves)}")
    print(f"  EDB Entries   : {len(all_exploits)}")
    print(f"  With Exploits : {len(cve_ids_with_exploits)}")

    if unique_cves:
        print()
        print_info("VULN", "Top findings:")
        SOURCE = {"nvd_api": "[API]", "bundled": "[DB]", "exploitdb": "[EDB]"}
        for cve in unique_cves[:15]:
            sev = cve.get("severity", "UNKNOWN").upper()
            if sev not in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
                sev = _cvss_to_severity(cve.get("cvss", 0))
            color = _severity_color(sev)
            cvss  = cve.get("cvss", 0)
            cid   = cve.get("id", "")
            title = cve.get("title", "")[:72]
            tag   = SOURCE.get(cve.get("source", ""), "[?]")
            xmark = f" {Fore.RED}[EXPLOIT]{Style.RESET_ALL}" if cid in cve_ids_with_exploits else ""
            print(f"  {color}[{sev:<8}]{Style.RESET_ALL} {tag} {cid}  CVSS {cvss:<4}{xmark}")
            print(f"             {title}")

    report_data = {
        "target":        target,
        "domain":        domain,
        "technologies":  tech_results,
        "cves":          unique_cves,
        "exploits":      all_exploits,
        "summary": {
            "total_cves":     len(unique_cves),
            "critical":       counts["CRITICAL"],
            "high":           counts["HIGH"],
            "medium":         counts["MEDIUM"],
            "low":            counts["LOW"],
            "with_exploits":  len(cve_ids_with_exploits),
            "exploitdb_hits": len(all_exploits),
            "nvd_api_used":   bool(api_key),
            "bundled_db_used": bool(bundled_db),
            "exploitdb_used": bool(edb_index),
        },
    }

    fpath = save_report("vuln_scanner", target, report_data, reports_dir, timestamp)
    print_success("VULN", f"Report saved: {fpath}")
