"""Module 2: OS & Service Version Detection + CVE/Exploit Search — nmap-powered."""

import csv
import json
import requests
import time
from pathlib import Path
from colorama import Fore, Style


NVD_API_BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0"


def query_nvd_api(product: str, version: str, api_key) -> list:
    from utils.apikeys import get_nvd_api_key

    key = api_key or get_nvd_api_key()
    headers = {}
    if key:
        headers["apiKey"] = key

    keyword = f"{product} {version}".strip()
    params = {
        "keywordSearch": keyword,
        "resultsPerPage": 20,
        "startIndex": 0,
    }

    try:
        resp = requests.get(NVD_API_BASE, params=params, headers=headers, timeout=15)

        if resp.status_code == 403:
            time.sleep(30)
            resp = requests.get(NVD_API_BASE, params=params, headers=headers, timeout=15)

        if resp.status_code != 200:
            return []

        data = resp.json()
        cves = []

        for vuln in data.get("vulnerabilities", []):
            cve = vuln.get("cve", {})
            cve_id = cve.get("id", "")

            cvss_score = 0.0
            severity = "UNKNOWN"
            metrics = cve.get("metrics", {})

            if "cvssMetricV31" in metrics:
                m = metrics["cvssMetricV31"][0]
                cvss_score = m["cvssData"]["baseScore"]
                severity = m["cvssData"]["baseSeverity"]
            elif "cvssMetricV30" in metrics:
                m = metrics["cvssMetricV30"][0]
                cvss_score = m["cvssData"]["baseScore"]
                severity = m["cvssData"]["baseSeverity"]
            elif "cvssMetricV2" in metrics:
                m = metrics["cvssMetricV2"][0]
                cvss_score = m["cvssData"]["baseScore"]
                severity = (
                    "HIGH" if cvss_score >= 7 else
                    "MEDIUM" if cvss_score >= 4 else "LOW"
                )

            descriptions = cve.get("descriptions", [])
            title = next(
                (d["value"] for d in descriptions if d.get("lang") == "en"),
                "No description available",
            )[:200]

            cpes = []
            for cfg_node in cve.get("configurations", []):
                for node in cfg_node.get("nodes", []):
                    for cpe_match in node.get("cpeMatch", []):
                        if cpe_match.get("vulnerable"):
                            cpes.append(cpe_match.get("criteria", ""))

            cves.append({
                "id": cve_id,
                "title": title,
                "severity": severity,
                "cvss": cvss_score,
                "url": f"https://nvd.nist.gov/vuln/detail/{cve_id}",
                "cpes": cpes[:5],
                "source": "nvd_api",
                "published": cve.get("published", ""),
            })

        return sorted(cves, key=lambda x: x["cvss"], reverse=True)

    except Exception:
        return []


def _load_exploitdb_index() -> list:
    edb_path = (
        Path(__file__).parent.parent / "wordlists" / "exploitdb" / "files_exploits.csv"
    )
    if not edb_path.exists():
        return []

    rows = []
    try:
        with open(edb_path, "r", encoding="utf-8", errors="replace") as f:
            reader = csv.DictReader(f)
            for row in reader:
                rows.append(row)
    except Exception:
        return []

    return rows


def search_exploitdb(product: str, version: str, edb_index: list) -> list:
    if not edb_index:
        return []

    tokens = []
    for word in (product + " " + version).lower().split():
        if word not in ("the", "a", "an", "of", "in", "for", "and", "or", "with"):
            tokens.append(word)

    if not tokens:
        return []

    results = []
    for row in edb_index:
        description = row.get("description", "").lower()
        score = sum(1 for token in tokens if token in description)

        if score >= 2:
            edb_id = row.get("id", "").strip()
            results.append({
                "id": edb_id,
                "title": row.get("description", "").strip(),
                "type": row.get("type", "").strip(),
                "platform": row.get("platform", "").strip(),
                "date": row.get("date_published", "").strip(),
                "path": row.get("file", "").strip(),
                "url": f"https://www.exploit-db.com/exploits/{edb_id}",
                "score": score,
                "source": "exploitdb",
            })

    results.sort(key=lambda x: (x["score"], x["date"]), reverse=True)
    return results[:10]


def _load_bundled_cve_db() -> dict:
    db_path = Path(__file__).parent.parent / "wordlists" / "cve_db.json"
    try:
        with open(db_path, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return {}


def lookup_cves_bundled(product: str, version: str, cve_db: dict) -> list:
    results = []
    product_lower = product.lower().strip()
    version_stripped = version.strip()
    version_major_minor = (
        ".".join(version_stripped.split(".")[:2]) if version_stripped else ""
    )

    for db_product, versions in cve_db.items():
        if product_lower in db_product.lower() or db_product.lower() in product_lower:
            for db_version, cves in versions.items():
                if db_version == version_stripped or (
                    version_major_minor and db_version.startswith(version_major_minor)
                ):
                    for cve in cves:
                        cve_copy = dict(cve)
                        cve_copy["source"] = "bundled_db"
                        results.append(cve_copy)

    seen = set()
    deduped = []
    for cve in sorted(results, key=lambda x: x.get("cvss", 0), reverse=True):
        if cve["id"] not in seen:
            seen.add(cve["id"])
            deduped.append(cve)

    return deduped


def run_service_detect(config: dict, reports_dir: str, timestamp: str) -> None:
    try:
        import nmap
    except ImportError:
        from utils.output import print_error, print_section_header
        from utils.report import save_report
        from utils.validators import extract_domain
        target = config.get("target", "unknown")
        print_section_header("Service Detection")
        print_error("SERVICE", "python-nmap not installed. Run: pip install python-nmap")
        save_report("servicedetect", target, {"error": "python-nmap not installed"}, reports_dir, timestamp)
        return False

    from utils.output import (
        print_status, print_found, print_error,
        print_section_header, print_success,
    )
    from utils.validators import extract_domain
    from utils.report import save_report
    from utils.apikeys import get_nvd_api_key

    target = config["target"]
    domain = extract_domain(target)

    print_section_header(f"Service Detection — Target: {domain}")

    try:
        nm = nmap.PortScanner()
    except nmap.PortScannerError:
        print_error("SERVICE", "nmap not found.")
        save_report("servicedetect", target, {"error": "nmap not installed"}, reports_dir, timestamp)
        return False

    sudo = config.get("nmap_sudo", False)
    scan_flag = "-sS" if sudo else "-sT"
    ports_str = ",".join(str(p) for p in config["ports"][:1000])

    os_flag = "-O" if sudo else ""
    nmap_args = f"{scan_flag} -sV --version-intensity 9 {os_flag} -T3 -p {ports_str} --open".strip()
    port_count = len(config["ports"][:1000])
    print_status("SERVICE", f"Running deep service scan — {port_count} ports, version-intensity 9...")

    try:
        nm.scan(hosts=domain, arguments=nmap_args)
    except Exception as e:
        print_error("SERVICE", f"nmap scan failed: {e}")
        save_report("servicedetect", target, {"error": str(e)}, reports_dir, timestamp)
        return False

    services = []
    for host in nm.all_hosts():
        for proto in nm[host].all_protocols():
            for port in sorted(nm[host][proto].keys()):
                port_data = nm[host][proto][port]
                if port_data["state"] != "open":
                    continue

                product = port_data.get("product", "")
                version = port_data.get("version", "")
                extrainfo = port_data.get("extrainfo", "")
                cpe = port_data.get("cpe", "")

                banner = " ".join(filter(None, [product, version, extrainfo])).strip()
                print_found("DETECT", f"{port}/{proto}  {banner}")

                services.append({
                    "port": port,
                    "protocol": proto,
                    "service": port_data.get("name", ""),
                    "product": product,
                    "version": version,
                    "extrainfo": extrainfo,
                    "cpe": cpe,
                    "banner": banner,
                    "cves": [],
                    "exploits": [],
                })

    print_status("CVE", "Searching vulnerability databases...")
    cve_db = _load_bundled_cve_db()
    edb_index = _load_exploitdb_index()
    nvd_key = get_nvd_api_key() or config.get("nvd_api_key")

    total_cves = 0
    total_exploits = 0

    for svc in services:
        if not svc["product"]:
            continue

        cves = []
        if nvd_key and svc["version"]:
            cves = query_nvd_api(svc["product"], svc["version"], nvd_key)

        if not cves:
            cves = lookup_cves_bundled(svc["product"], svc["version"], cve_db)

        exploits = search_exploitdb(svc["product"], svc["version"], edb_index)

        svc["cves"] = cves
        svc["exploits"] = exploits
        svc["cve_count"] = len(cves)
        svc["exploit_count"] = len(exploits)
        total_cves += len(cves)
        total_exploits += len(exploits)

        if cves or exploits:
            print(f"\n  {svc['product']} {svc['version']}:")
            for cve in cves[:5]:
                sev = cve.get("severity", "UNKNOWN")
                sev_color = Fore.RED if sev in ("CRITICAL", "HIGH") else Fore.YELLOW
                print(
                    f"    {sev_color}[{sev}]{Style.RESET_ALL} "
                    f"{cve['id']} — {cve.get('title', '')[:80]} "
                    f"(CVSS: {cve.get('cvss', 0)})"
                )
            for exp in exploits[:3]:
                print(
                    f"    {Fore.RED}[EXPLOIT]{Style.RESET_ALL} "
                    f"EDB-{exp['id']} — {exp['title'][:60]} ({exp.get('type', '')})"
                )

    print_status(
        "STATS",
        f"{len(services)} services | {total_cves} CVEs | {total_exploits} exploits",
    )

    results = {
        "engine": "nmap",
        "nmap_args": nmap_args,
        "services": services,
        "cve_source": "nvd_api+exploitdb+bundled",
        "total_cves_found": total_cves,
        "total_exploits_found": total_exploits,
    }

    path = save_report("servicedetect", target, results, reports_dir, timestamp)
    print_success("REPORT", path)
