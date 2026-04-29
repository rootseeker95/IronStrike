"""Module 9: Full DNS record enumeration & zone transfer test."""

from urllib.parse import urlparse

import dns.exception
import dns.query
import dns.resolver
import dns.zone

from colorama import Fore, Style

from utils.dns_client import build_resolver
from utils.output import print_error, print_info, print_success, print_warning, print_header
from utils.report import save_report


RECORD_TYPES = ["A", "AAAA", "MX", "NS", "TXT", "SOA", "SRV", "CNAME", "PTR"]

DKIM_SELECTORS = ["default", "google", "selector1", "selector2", "k1", "mail", "dkim"]


def _extract_domain(target: str) -> str:
    if "://" not in target:
        target = "http://" + target
    parsed = urlparse(target)
    host = parsed.hostname or target
    return host.split(":")[0]


def _query_record(resolver: dns.resolver.Resolver, domain: str, rtype: str) -> list:
    try:
        answers = resolver.resolve(domain, rtype)
        return [str(r) for r in answers]
    except (
        dns.resolver.NXDOMAIN,
        dns.resolver.NoAnswer,
        dns.resolver.NoNameservers,
        dns.exception.Timeout,
    ):
        return []
    except Exception:
        return []


def _try_zone_transfer(nameserver: str, domain: str) -> dict:
    result = {"nameserver": nameserver, "vulnerable": False, "records": []}
    try:
        z = dns.zone.from_xfr(dns.query.xfr(nameserver, domain, timeout=10))
        records = []
        for name, node in z.nodes.items():
            rdatasets = node.rdatasets
            for rdataset in rdatasets:
                for rdata in rdataset:
                    rtype_name = dns.rdatatype.to_text(rdataset.rdtype)
                    records.append(f"{name} {rdataset.ttl} {rtype_name} {rdata}")
        result["vulnerable"] = True
        result["records"] = records
    except Exception:
        result["vulnerable"] = False
    return result


def _analyse_spf(txt_records: list) -> dict:
    spf_record = None
    for txt in txt_records:
        if "v=spf1" in txt.lower():
            spf_record = txt
            break

    if not spf_record:
        return {"found": False, "record": None, "policy": "none", "grade": "D",
                "description": "No SPF record found"}

    record_lower = spf_record.lower()
    if "-all" in record_lower:
        policy, grade, description = "fail", "A", "Hard fail  -  unauthorized senders rejected"
    elif "~all" in record_lower:
        policy, grade, description = "softfail", "B", "Soft fail  -  unauthorized senders marked"
    elif "?all" in record_lower:
        policy, grade, description = "neutral", "C", "Neutral  -  no policy enforced"
    elif "+all" in record_lower:
        policy, grade, description = "pass", "F", "DANGEROUS: All senders accepted (open relay)"
    else:
        policy, grade, description = "none", "D", "No 'all' mechanism  -  policy incomplete"

    return {
        "found":       True,
        "record":      spf_record,
        "policy":      policy,
        "grade":       grade,
        "description": description,
    }


def _analyse_dmarc(resolver: dns.resolver.Resolver, domain: str) -> dict:
    dmarc_domain = f"_dmarc.{domain}"
    records = _query_record(resolver, dmarc_domain, "TXT")
    dmarc_record = None
    for r in records:
        if "v=dmarc1" in r.lower():
            dmarc_record = r
            break

    if not dmarc_record:
        return {"found": False, "record": None, "policy": "missing", "grade": "F",
                "description": "No DMARC record found"}

    m_policy = None
    for part in dmarc_record.split(";"):
        part = part.strip()
        if part.lower().startswith("p="):
            m_policy = part[2:].strip().lower()
            break

    if m_policy == "reject":
        grade, description = "A", "Reject  -  non-compliant emails rejected"
    elif m_policy == "quarantine":
        grade, description = "B", "Quarantine  -  non-compliant emails go to spam"
    elif m_policy == "none":
        grade, description = "C", "None  -  monitoring only, no enforcement"
    else:
        grade, description = "F", "Missing or invalid policy directive"

    return {
        "found":       True,
        "record":      dmarc_record,
        "policy":      m_policy or "none",
        "grade":       grade,
        "description": description,
    }


def _analyse_dkim(resolver: dns.resolver.Resolver, domain: str) -> dict:
    for selector in DKIM_SELECTORS:
        dkim_domain = f"{selector}._domainkey.{domain}"
        records = _query_record(resolver, dkim_domain, "TXT")
        for r in records:
            if "p=" in r.lower() or "v=dkim1" in r.lower():
                return {
                    "found":    True,
                    "selector": selector,
                    "domain":   dkim_domain,
                    "record":   r,
                }
    return {"found": False, "selector": None, "domain": None, "record": None}


def _grade_color(grade: str) -> str:
    if grade == "A":
        return Fore.GREEN
    if grade == "B":
        return Fore.CYAN
    if grade in ("C", "D"):
        return Fore.YELLOW
    return Fore.RED


def run_dns_enum(config: dict, reports_dir: str, timestamp: str) -> None:
    target = config.get("target", "")
    domain = _extract_domain(target)

    print_header("DNS Enumeration")
    print_info("DNS", f"Target domain: {domain}")

    resolver = build_resolver(config)

    records: dict = {}
    ns_servers: list = []

    for rtype in RECORD_TYPES:
        print_info("DNS", f"Querying {rtype} records...")
        answers = _query_record(resolver, domain, rtype)
        records[rtype] = answers
        if answers:
            for ans in answers:
                print_success(rtype, ans)
            if rtype == "NS":
                for ns in answers:
                    ns_clean = ns.rstrip(".")
                    if ns_clean:
                        ns_servers.append(ns_clean)
        else:
            print_info(rtype, "(no records found)")

    print_header("Zone Transfer (AXFR) Tests")
    zone_transfers: list = []

    if not ns_servers:
        print_warning("AXFR", "No NS records found  -  skipping zone transfer tests")
    else:
        for ns in ns_servers:
            print_info("AXFR", f"Trying zone transfer from {ns}...")
            result = _try_zone_transfer(ns, domain)
            zone_transfers.append(result)
            if result["vulnerable"]:
                print(f"{Fore.RED}[AXFR]{Style.RESET_ALL} "
                      f"VULNERABLE: {ns} allowed zone transfer! "
                      f"({len(result['records'])} records leaked){Style.RESET_ALL}")
                for r in result["records"][:10]:
                    print(f"  {Fore.RED}{r}{Style.RESET_ALL}")
            else:
                print_success("AXFR", f"{ns}  -  zone transfer refused (secure)")

    print_header("Email Security Analysis")

    spf = _analyse_spf(records.get("TXT", []))
    dmarc = _analyse_dmarc(resolver, domain)
    dkim = _analyse_dkim(resolver, domain)

    spf_color = _grade_color(spf.get("grade", "F"))
    print(f"\n  {Fore.CYAN}SPF:{Style.RESET_ALL}")
    if spf["found"]:
        print(f"    Record  : {spf['record']}")
    print(f"    Policy  : {spf['policy']}")
    print(f"    Grade   : {spf_color}{spf['grade']}{Style.RESET_ALL}  -  {spf['description']}")

    dmarc_color = _grade_color(dmarc.get("grade", "F"))
    print(f"\n  {Fore.CYAN}DMARC:{Style.RESET_ALL}")
    if dmarc["found"]:
        print(f"    Record  : {dmarc['record']}")
    print(f"    Policy  : {dmarc['policy']}")
    print(f"    Grade   : {dmarc_color}{dmarc['grade']}{Style.RESET_ALL}  -  {dmarc['description']}")

    print(f"\n  {Fore.CYAN}DKIM:{Style.RESET_ALL}")
    if dkim["found"]:
        print_success("DKIM", f"Found via selector '{dkim['selector']}' at {dkim['domain']}")
        print(f"    Record  : {dkim['record'][:100]}...")
    else:
        print_warning("DKIM", "No DKIM record found with standard selectors")

    print(f"\n  {'Protocol':<10} {'Grade':<8} {'Status'}")
    print(f"  {'-'*40}")
    for proto, info in [("SPF", spf), ("DMARC", dmarc)]:
        grade = info.get("grade", "?")
        color = _grade_color(grade)
        found = "Configured" if info.get("found") else "Missing"
        print(f"  {proto:<10} {color}{grade:<8}{Style.RESET_ALL} {found}")
    dkim_color = Fore.GREEN if dkim["found"] else Fore.RED
    dkim_status = f"Found ({dkim['selector']})" if dkim["found"] else "Not found"
    print(f"  {'DKIM':<10} {dkim_color}{'A' if dkim['found'] else 'F':<8}{Style.RESET_ALL} {dkim_status}")

    subdomains_found = []
    for rtype in ["CNAME", "MX", "NS", "SRV"]:
        for r in records.get(rtype, []):
            if domain in r:
                subdomains_found.append(r.rstrip("."))

    report_data = {
        "domain":         domain,
        "records":        records,
        "zone_transfers": zone_transfers,
        "email_security": {
            "spf":  spf,
            "dmarc": dmarc,
            "dkim": dkim,
        },
        "ns_servers":     ns_servers,
        "summary": {
            "ns_count":              len(ns_servers),
            "zone_transfer_vulnerable": any(z["vulnerable"] for z in zone_transfers),
            "spf_grade":             spf.get("grade", "F"),
            "dmarc_grade":           dmarc.get("grade", "F"),
            "dkim_found":            dkim["found"],
            "total_record_types":    sum(1 for v in records.values() if v),
        },
    }

    fpath = save_report("dns_enum", target, report_data, reports_dir, timestamp)
    print_success("DNS", f"Report saved: {fpath}")
