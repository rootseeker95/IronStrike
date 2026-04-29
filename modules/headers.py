"""Module 10: HTTP security headers audit with remediation advice."""

import re

import urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


SECURITY_HEADERS = [
    {
        "name": "Content-Security-Policy",
        "weight": 15,
        "severity": "High",
        "recommendation": (
            "Add Content-Security-Policy header. "
            "Start with: default-src 'self'; script-src 'self'; style-src 'self'"
        ),
    },
    {
        "name": "Strict-Transport-Security",
        "weight": 15,
        "severity": "High",
        "recommendation": (
            "Add Strict-Transport-Security header with at least: "
            "max-age=31536000; includeSubDomains"
        ),
    },
    {
        "name": "X-Content-Type-Options",
        "weight": 10,
        "severity": "Medium",
        "recommendation": "Set X-Content-Type-Options: nosniff to prevent MIME-type sniffing",
    },
    {
        "name": "X-Frame-Options",
        "weight": 10,
        "severity": "Medium",
        "recommendation": (
            "Set X-Frame-Options: DENY or SAMEORIGIN to prevent clickjacking attacks"
        ),
    },
    {
        "name": "Referrer-Policy",
        "weight": 10,
        "severity": "Medium",
        "recommendation": (
            "Add Referrer-Policy header. "
            "Recommended: no-referrer or strict-origin-when-cross-origin"
        ),
    },
    {
        "name": "Permissions-Policy",
        "weight": 10,
        "severity": "Medium",
        "recommendation": (
            "Add Permissions-Policy header to restrict browser feature access. "
            "Example: geolocation=(), microphone=(), camera=()"
        ),
    },
    {
        "name": "X-XSS-Protection",
        "weight": 5,
        "severity": "Low",
        "recommendation": (
            "Set X-XSS-Protection: 0 (modern browsers) or 1; mode=block (legacy support)"
        ),
    },
    {
        "name": "Cache-Control",
        "weight": 5,
        "severity": "Low",
        "recommendation": (
            "Add Cache-Control: no-store, no-cache for pages with sensitive data"
        ),
    },
    {
        "name": "Cross-Origin-Embedder-Policy",
        "weight": 5,
        "severity": "Low",
        "recommendation": "Set Cross-Origin-Embedder-Policy: require-corp",
    },
    {
        "name": "Cross-Origin-Opener-Policy",
        "weight": 5,
        "severity": "Low",
        "recommendation": "Set Cross-Origin-Opener-Policy: same-origin",
    },
    {
        "name": "Cross-Origin-Resource-Policy",
        "weight": 5,
        "severity": "Low",
        "recommendation": "Set Cross-Origin-Resource-Policy: same-origin or same-site",
    },
]

TOTAL_POSSIBLE_SCORE = sum(h["weight"] for h in SECURITY_HEADERS)


def _validate_header(header_name: str, value: str) -> tuple[bool, str | None]:
    name_lower = header_name.lower()

    if name_lower == "strict-transport-security":
        m = re.search(r"max-age\s*=\s*(\d+)", value, re.IGNORECASE)
        if not m:
            return False, "max-age directive missing"
        max_age = int(m.group(1))
        if max_age < 31536000:
            return False, f"max-age={max_age} is below recommended 31536000 (1 year)"
        return True, None

    if name_lower == "x-content-type-options":
        if "nosniff" not in value.lower():
            return False, f"value '{value}' should be 'nosniff'"
        return True, None

    if name_lower == "x-frame-options":
        val_upper = value.strip().upper()
        if val_upper not in ("DENY", "SAMEORIGIN"):
            return False, f"value '{value}' should be DENY or SAMEORIGIN"
        return True, None

    if name_lower == "content-security-policy":
        if value.strip():
            return True, None
        return False, "CSP value is empty"

    if name_lower == "referrer-policy":
        if value.strip():
            return True, None
        return False, "Referrer-Policy value is empty"

    if name_lower == "permissions-policy":
        if value.strip():
            return True, None
        return False, "Permissions-Policy value is empty"

    if value.strip():
        return True, None
    return False, "header value is empty"


LEAKAGE_HEADERS = ["Server", "X-Powered-By", "X-AspNet-Version", "X-Generator",
                   "X-Runtime", "X-Version", "Via"]

LEAKAGE_RECOMMENDATIONS = {
    "Server": "Remove or obfuscate the Server header to prevent web server version disclosure",
    "X-Powered-By": "Remove X-Powered-By header to prevent technology stack disclosure",
    "X-AspNet-Version": "Remove X-AspNet-Version header to prevent .NET version disclosure",
    "X-Generator": "Remove X-Generator header to prevent CMS/generator disclosure",
    "X-Runtime": "Remove X-Runtime header to prevent framework version disclosure",
    "X-Version": "Remove X-Version header to prevent version information disclosure",
    "Via": "Consider removing Via header to prevent proxy/CDN infrastructure disclosure",
}


def _check_info_leakage(resp_headers: dict) -> list:
    leakage = []
    for header in LEAKAGE_HEADERS:
        for k, v in resp_headers.items():
            if k.lower() == header.lower() and v.strip():
                leakage.append({
                    "header": header,
                    "value": v,
                    "recommendation": LEAKAGE_RECOMMENDATIONS.get(
                        header,
                        f"Consider removing {header} to prevent information disclosure",
                    ),
                })
                break
    return leakage


def _score_to_grade(score: int) -> str:
    if score >= 90:
        return "A"
    if score >= 70:
        return "B"
    if score >= 50:
        return "C"
    if score >= 30:
        return "D"
    return "F"


def run_headers(config: dict, reports_dir: str, timestamp: str) -> None:
    from utils.output import (
        print_status, print_found, print_warning, print_error,
        print_section_header, print_success,
    )
    from utils.validators import extract_domain
    from utils.report import save_report
    from utils.http_client import build_session

    target = config["target"]
    domain = extract_domain(target)
    timeout = config.get("timeout", 10)

    print_section_header(f"HTTP Security Headers Audit — {domain}")

    session = build_session(config)
    session.verify = False  # Accept self-signed / expired certs on scanned targets

    try:
        resp = session.get(target, timeout=session._timeout)
        resp_headers = dict(resp.headers)
        final_url = resp.url
    except Exception as exc:
        print_error("HEADERS", f"Failed to fetch target: {exc}")
        save_report(
            "headers", target,
            {"error": str(exc)},
            reports_dir, timestamp,
        )
        return False

    print_status("HEADERS", f"Response status: {resp.status_code}  URL: {final_url}")

    header_results = []
    score_earned = 0

    for hdr_def in SECURITY_HEADERS:
        hdr_name = hdr_def["name"]
        weight = hdr_def["weight"]
        severity = hdr_def["severity"]
        recommendation = hdr_def["recommendation"]

        actual_value = None
        for k, v in resp_headers.items():
            if k.lower() == hdr_name.lower():
                actual_value = v
                break

        if actual_value is None:
            status = "missing"
            is_good = False
            issue = None
            print_warning(
                severity.upper()[:3],
                f"MISSING  {hdr_name:<40} [{severity}]",
            )
        else:
            is_good, issue = _validate_header(hdr_name, actual_value)
            if is_good:
                status = "good"
                score_earned += weight
                recommendation = None
                print_found(
                    "OK",
                    f"PRESENT  {hdr_name:<40} = {actual_value[:60]}",
                )
            else:
                status = "misconfigured"
                # Partial credit: still present but misconfigured — award half weight
                score_earned += weight // 2
                print_warning(
                    severity.upper()[:3],
                    f"WEAK     {hdr_name:<40} = {actual_value[:60]}"
                    + (f"  [{issue}]" if issue else ""),
                )
                if issue:
                    recommendation = f"{recommendation}  (Issue: {issue})"

        header_results.append({
            "name": hdr_name,
            "present": actual_value is not None,
            "value": actual_value,
            "status": status,
            "severity": severity,
            "recommendation": recommendation,
        })

    score = min(int((score_earned / TOTAL_POSSIBLE_SCORE) * 100), 100)
    grade = _score_to_grade(score)

    additional_headers = {}
    info_leakage = _check_info_leakage(resp_headers)

    for item in info_leakage:
        additional_headers[item["header"]] = item["value"]
        print_warning("LEAK", f"{item['header']}: {item['value'][:80]}")

    grade_labels = {
        "A": "A  (Excellent)",
        "B": "B  (Good)",
        "C": "C  (Needs improvement)",
        "D": "D  (Poor)",
        "F": "F  (Critical — many headers missing)",
    }
    print_found("SCORE", f"Security Score: {score}/100  Grade: {grade_labels.get(grade, grade)}")

    missing_high = [
        h["name"] for h in header_results
        if h["status"] == "missing" and h["severity"] == "High"
    ]
    if missing_high:
        print_warning("HEADERS", f"Critical missing headers: {', '.join(missing_high)}")

    results = {
        "target": target,
        "score": score,
        "grade": grade,
        "headers": header_results,
        "additional_headers_found": additional_headers,
        "info_leakage": info_leakage,
    }

    path = save_report("headers", target, results, reports_dir, timestamp)
    print_success("REPORT", path)
