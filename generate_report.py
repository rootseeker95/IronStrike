"""IronStrike HTML Report Generator."""

import glob
import json
import os
from datetime import datetime
from pathlib import Path

MODULES = [
    ("portscan",      ["portscan"],                        "Port Scan"),
    ("servicedetect", ["servicedetect", "service_detect"], "Service Detect"),
    ("subdomain",     ["subdomain"],                       "Subdomain Finder"),
    ("dirbuster",     ["dirbuster"],                       "Directory Finder"),
    ("waf",           ["waf_detector"],                    "WAF Detector"),
    ("tech",          ["tech_detect", "techdetect"],       "Tech Detect"),
    ("ssl",           ["ssl_analyzer"],                    "SSL Analyzer"),
    ("vuln",          ["vuln_scanner"],                    "Vulnerability Scanner"),
    ("dns",           ["dns_enum"],                        "DNS Enumeration"),
    ("headers",       ["headers"],                         "HTTP Headers"),
    ("cloud",         ["cloud_enum"],                      "Cloud Enumeration"),
    ("httpmethods",   ["http_methods"],                    "HTTP Method Enumerator"),
]


def _h(text) -> str:
    if text is None:
        return ""
    text = str(text)
    return (text
            .replace("&", "&amp;")
            .replace("<", "&lt;")
            .replace(">", "&gt;")
            .replace('"', "&quot;"))


def _fmt_date(iso_str) -> str:
    if not iso_str:
        return ""
    try:
        s = str(iso_str)
        s = s[:19].replace("T", " ")
        return s
    except Exception:
        return str(iso_str)[:19]


def _severity_badge(severity: str) -> str:
    sev = (severity or "").upper()
    if sev == "CRITICAL":
        return f'<span class="severity-critical">{_h(severity)}</span>'
    elif sev == "HIGH":
        return f'<span class="severity-high">{_h(severity)}</span>'
    elif sev == "MEDIUM":
        return f'<span class="severity-medium">{_h(severity)}</span>'
    elif sev == "LOW":
        return f'<span class="severity-low">{_h(severity)}</span>'
    else:
        return f'<span class="severity-info">{_h(severity)}</span>'


def _load_report(filepath: str):
    try:
        with open(filepath, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception as e:
        print(f"[WARN] Failed to load {filepath}: {e}")
        return None


def _score_color(score: int) -> str:
    if score >= 90:
        return "#2a9d8f"
    elif score >= 70:
        return "#f4a261"
    elif score >= 40:
        return "#ff6b35"
    else:
        return "#e94560"


def find_module_reports(reports_dir: str, domain: str) -> dict:
    domain = domain.lower()
    domain_underscore = domain.replace(".", "_")
    found = {}

    for section_id, prefixes, display_name in MODULES:
        candidates = []
        for prefix in prefixes:
            for dv in [domain, domain_underscore]:
                pattern = os.path.join(reports_dir, f"{prefix}_{dv}_*.json")
                candidates.extend(glob.glob(pattern))

        if candidates:
            candidates.sort(reverse=True)
            found[section_id] = (display_name, candidates[0])

    return found


def compute_risk_score(found_reports: dict):
    score = 100
    critical_findings = []

    if "vuln" in found_reports:
        data = _load_report(found_reports["vuln"][1])
        if data:
            summary = data.get("results", {}).get("summary", {})
            n_crit = summary.get("critical", 0)
            n_high = summary.get("high", 0)
            n_med  = summary.get("medium", 0)
            score -= min(n_crit * 15, 60)
            score -= min(n_high * 8, 24)
            score -= min(n_med * 4, 12)
            if n_crit:
                critical_findings.append(f"{n_crit} CRITICAL CVE(s) found")

    if "ssl" in found_reports:
        data = _load_report(found_reports["ssl"][1])
        if data:
            grade = data.get("results", {}).get("grade", "")
            if grade in ("D", "F"):
                score -= 10
                critical_findings.append(f"SSL grade: {grade}")

    if "headers" in found_reports:
        data = _load_report(found_reports["headers"][1])
        if data:
            h_score = data.get("results", {}).get("score", 100)
            if isinstance(h_score, (int, float)) and h_score < 50:
                score -= 5
                critical_findings.append(f"HTTP headers score: {h_score}/100")

    if "cloud" in found_reports:
        data = _load_report(found_reports["cloud"][1])
        if data:
            public_buckets = [b for b in data.get("results", {}).get("found_buckets", [])
                              if b.get("public")]
            if public_buckets:
                score -= 5
                critical_findings.append(f"{len(public_buckets)} public cloud bucket(s) found")

    score = max(0, min(100, score))

    if score >= 90:
        label = "Low Risk"
    elif score >= 70:
        label = "Medium Risk"
    elif score >= 40:
        label = "High Risk"
    else:
        label = "Critical Risk"

    return score, label, critical_findings


def get_quick_stats(found_reports: dict) -> dict:
    stats = {
        "open_ports": "—", "subdomains": "—", "directories": "—",
        "cves": "—", "exploits": "—", "waf_detected": "—",
        "ssl_grade": "—", "headers_score": "—",
    }

    if "portscan" in found_reports:
        d = _load_report(found_reports["portscan"][1])
        if d:
            stats["open_ports"] = str(d.get("results", {}).get("summary", {}).get("open_count", 0))

    if "subdomain" in found_reports:
        d = _load_report(found_reports["subdomain"][1])
        if d:
            stats["subdomains"] = str(d.get("results", {}).get("summary", {}).get("total_found", 0))

    if "dirbuster" in found_reports:
        d = _load_report(found_reports["dirbuster"][1])
        if d:
            stats["directories"] = str(d.get("results", {}).get("summary", {}).get("total_found", 0))

    if "vuln" in found_reports:
        d = _load_report(found_reports["vuln"][1])
        if d:
            s = d.get("results", {}).get("summary", {})
            stats["cves"] = str(s.get("total_cves", 0))
            stats["exploits"] = str(s.get("with_exploits", 0))

    if "waf" in found_reports:
        d = _load_report(found_reports["waf"][1])
        if d:
            stats["waf_detected"] = "Yes" if d.get("results", {}).get("waf_detected") else "No"

    if "ssl" in found_reports:
        d = _load_report(found_reports["ssl"][1])
        if d:
            stats["ssl_grade"] = d.get("results", {}).get("grade", "?")

    if "headers" in found_reports:
        d = _load_report(found_reports["headers"][1])
        if d:
            sc = d.get("results", {}).get("score", 0)
            gr = d.get("results", {}).get("grade", "?")
            stats["headers_score"] = f"{sc}/100 ({gr})"

    return stats


def render_portscan(data: dict) -> str:
    r = data.get("results", {})
    ports = r.get("open_ports", [])
    count = r.get("summary", {}).get("open_count", len(ports))
    out = f"<p><strong>Open Ports Found:</strong> {count}</p>"
    if not ports:
        return out + "<p><em>No open ports found.</em></p>"

    rows = ""
    for p in ports:
        pv = _h(f"{p.get('product','')} {p.get('version','')}".strip())
        risk = p.get("risk_level", "Low")
        rc = "#e94560" if risk in ("Critical","High") else "#f4a261" if risk=="Medium" else "#2a9d8f"
        rows += (f"<tr><td>{_h(p.get('port',''))}</td><td>{_h(p.get('protocol',''))}</td>"
                 f"<td>{_h(p.get('service',''))}</td><td>{pv}</td>"
                 f"<td style='color:{rc}'>{_h(risk)}</td>"
                 f"<td style='font-size:.75em'>{_h(p.get('cpe',''))}</td></tr>")

    return out + ("<table><thead><tr>"
                  "<th>Port</th><th>Protocol</th><th>Service</th>"
                  "<th>Product/Version</th><th>Risk Level</th><th>CPE</th>"
                  f"</tr></thead><tbody>{rows}</tbody></table>")


def render_servicedetect(data: dict) -> str:
    r = data.get("results", {})
    services = r.get("services", [])
    if not services:
        return "<p><em>No services detected.</em></p>"

    summary = (f"<p><strong>Services:</strong> {len(services)} | "
               f"<strong>CVEs:</strong> {r.get('total_cves_found',0)} | "
               f"<strong>Exploits:</strong> {r.get('total_exploits_found',0)}</p>")

    rows = ""
    for svc in services:
        cves     = svc.get("cves", [])
        exploits = svc.get("exploits", [])
        nc = svc.get("cve_count", len(cves))
        ne = svc.get("exploit_count", len(exploits))
        cc = "color:#e94560" if nc > 0 else ""
        ec = "color:#ff6b35" if ne > 0 else ""
        rows += (f"<tr>"
                 f"<td>{_h(svc.get('port',''))}/{_h(svc.get('protocol','tcp'))}</td>"
                 f"<td>{_h(svc.get('service',''))}</td>"
                 f"<td>{_h(svc.get('product',''))}</td>"
                 f"<td>{_h(svc.get('version',''))}</td>"
                 f"<td style='{cc}'>{nc}</td>"
                 f"<td style='{ec}'>{ne}</td></tr>")

        if cves:
            inner = ""
            for cve in cves:
                sev = cve.get("severity","UNKNOWN")
                inner += (f"<tr><td><a href='{_h(cve.get('url','#'))}' target='_blank'>"
                          f"{_h(cve.get('id',''))}</a></td>"
                          f"<td>{_severity_badge(sev)}</td>"
                          f"<td>{_h(cve.get('cvss',''))}</td>"
                          f"<td style='font-size:.8em'>{_h(cve.get('title','')[:100])}</td></tr>")
            rows += (f"<tr><td colspan='6' style='padding:4px 12px'>"
                     f"<table style='background:#1a1a2e'><thead><tr>"
                     f"<th>CVE ID</th><th>Severity</th><th>CVSS</th><th>Title</th>"
                     f"</tr></thead><tbody>{inner}</tbody></table></td></tr>")

    header = ("<table><thead><tr>"
              "<th>Port</th><th>Service</th><th>Product</th><th>Version</th>"
              "<th>CVEs</th><th>Exploits</th></tr></thead><tbody>")
    return summary + header + rows + "</tbody></table>"


def render_subdomain(data: dict) -> str:
    r = data.get("results", {})
    subs = r.get("subdomains", [])
    s = r.get("summary", {})
    wildcard = r.get("wildcard_detected", False)
    wc = "<span style='color:#e94560'>Yes</span>" if wildcard else "<span style='color:#2a9d8f'>No</span>"

    out = (f"<p><strong>Found:</strong> {s.get('total_found', len(subs))} | "
           f"<strong>Wildcard DNS:</strong> {wc} | "
           f"<strong>HTTP Alive:</strong> {s.get('http_alive', 0)}</p>")

    if not subs:
        return out + "<p><em>No subdomains found.</em></p>"

    rows = ""
    for sub in subs:
        ips = sub.get("ips", [])
        ip_str = ", ".join(ips) if ips else ""
        st = sub.get("http_status")
        sc = "color:#2a9d8f" if st and st < 400 else "color:#f4a261" if st else ""
        rows += (f"<tr><td>{_h(sub.get('subdomain',''))}</td>"
                 f"<td style='font-size:.8em'>{_h(ip_str)}</td>"
                 f"<td style='{sc}'>{_h(str(st) if st else '')}</td>"
                 f"<td>{_h((sub.get('page_title') or '')[:40])}</td>"
                 f"<td>{_h(sub.get('server') or '')}</td>"
                 f"<td>{_h(sub.get('discovery_method',''))}</td></tr>")

    hdr = ("<table><thead><tr>"
           "<th>Subdomain</th><th>IPs</th><th>HTTP Status</th>"
           "<th>Page Title</th><th>Server</th><th>Discovery Method</th>"
           "</tr></thead><tbody>")
    return out + hdr + rows + "</tbody></table>"


def render_dirbuster(data: dict) -> str:
    r = data.get("results", {})
    paths = r.get("found_paths", [])
    s = r.get("summary", {})

    out = (f"<p><strong>Paths Found:</strong> {s.get('total_found', len(paths))} "
           f"out of <strong>{s.get('total_tested', 0)}</strong> tested</p>")

    if not paths:
        return out + "<p><em>No paths found.</em></p>"

    rows = ""
    for p in paths:
        st = p.get("status_code", 0)
        sc = ("color:#2a9d8f" if st == 200 else
              "color:#f4a261" if st in (301, 302) else
              "color:#e94560" if st == 403 else "")
        rows += (f"<tr><td>{_h(p.get('path',''))}</td>"
                 f"<td style='font-size:.75em'><a href='{_h(p.get('url','#'))}' target='_blank'>"
                 f"{_h(p.get('url','')[:60])}</a></td>"
                 f"<td style='{sc}'>{_h(st)}</td>"
                 f"<td>{_h(p.get('content_length',''))}</td>"
                 f"<td style='font-size:.75em'>{_h((p.get('content_type') or '')[:40])}</td>"
                 f"<td style='font-size:.75em'>{_h(p.get('redirect') or '')}</td></tr>")

    hdr = ("<table><thead><tr>"
           "<th>Path</th><th>URL</th><th>Status</th>"
           "<th>Content Length</th><th>Content Type</th><th>Redirect</th>"
           "</tr></thead><tbody>")
    return out + hdr + rows + "</tbody></table>"


def render_waf(data: dict) -> str:
    r = data.get("results", {})
    detected = r.get("waf_detected", False)
    wafs = r.get("detected_wafs", [])
    methods_map = r.get("detection_methods", {})
    block_page = r.get("block_page", {})
    rate_limit = r.get("rate_limiting", {})
    payload_responses = r.get("payload_responses", [])
    timing = r.get("timing_analysis", {})
    protocol_tests = r.get("protocol_tests", [])
    challenge = r.get("challenge_detection", {})

    badge = "<span style='color:#e94560'>Yes</span>" if detected else "<span style='color:#2a9d8f'>No</span>"
    out = f"<p><strong>WAF Detected:</strong> {badge}</p>"

    if methods_map:
        rows = ""
        labels = {
            "header_signatures":     "Method A — Header Signatures",
            "block_page":            "Method B — Block Page",
            "rate_limiting":         "Method C — Rate Limiting",
            "payload_fingerprinting":"Method D — Payload Fingerprinting",
            "behavioral_timing":     "Method E — Behavioral Timing",
            "protocol_fingerprinting":"Method F — Protocol Fingerprinting",
            "challenge_detection":   "Method G — JS/CAPTCHA Challenge",
        }
        for key, label in labels.items():
            val = methods_map.get(key, False)
            tick = "<span style='color:#2a9d8f'>&#10003; Triggered</span>" if val else "<span style='color:#666'>&#10007; Not detected</span>"
            rows += f"<tr><td>{label}</td><td>{tick}</td></tr>"
        out += ("<h4>Detection Methods</h4><table><thead><tr>"
                "<th>Method</th><th>Result</th></tr></thead>"
                f"<tbody>{rows}</tbody></table>")

    if wafs:
        rows = ""
        for w in wafs:
            ev = "<br>".join(_h(e) for e in w.get("evidence", []))
            conf = w.get("confidence", 0)
            conf_color = "#2a9d8f" if conf >= 80 else "#f4a261" if conf >= 50 else "#888"
            rows += (f"<tr><td><strong>{_h(w.get('name',''))}</strong></td>"
                     f"<td style='color:{conf_color};font-weight:bold'>{conf}%</td>"
                     f"<td style='font-size:.85em'>{ev}</td></tr>")
        out += ("<h4>Detected WAFs</h4><table><thead><tr>"
                "<th>Name</th><th>Confidence %</th><th>Evidence</th>"
                f"</tr></thead><tbody>{rows}</tbody></table>")

    if block_page.get("detected"):
        out += (f"<p><strong>Block Page:</strong> "
                f"<span style='color:#e94560'>{_h(block_page.get('waf','?'))}</span>"
                f" triggered by {_h(block_page.get('trigger',''))}</p>")
    if rate_limit.get("detected"):
        out += (f"<p><strong>Rate Limiting:</strong> "
                f"<span style='color:#f4a261'>Blocked after "
                f"{_h(rate_limit.get('requests_before_block','?'))} requests "
                f"(HTTP {_h(rate_limit.get('status_code',''))})</span></p>")

    if payload_responses:
        rows = ""
        for pr in payload_responses:
            st = pr.get("status_code", "—")
            sc = ("color:#e94560" if st in (403, 406, 429, 503)
                  else "color:#2a9d8f" if st == 200 else "")
            blocked = pr.get("block_detected", False)
            blk_txt = "<span style='color:#e94560'>Yes</span>" if blocked else "<span style='color:#888'>No</span>"
            rows += (f"<tr><td>{_h(pr.get('payload_name',''))}</td>"
                     f"<td style='{sc}'>{_h(st)}</td>"
                     f"<td>{_h(pr.get('response_time_ms',''))}ms</td>"
                     f"<td>{blk_txt}</td></tr>")
        out += ("<h4>Method D — Payload Responses</h4><table><thead><tr>"
                "<th>Payload</th><th>Status</th><th>Time</th><th>Block Page</th>"
                f"</tr></thead><tbody>{rows}</tbody></table>")

    if timing.get("baseline_ms") is not None:
        behavior_map = {
            "deep_inspection_delay": ("<span style='color:#f4a261'>Deep inspection delay "
                                      "(2x+ slower on complex payloads)</span>"),
            "fast_pattern_block":    ("<span style='color:#f4a261'>Fast pattern matching "
                                      "(uniform fast 403s)</span>"),
            "no_significant_difference": "<span style='color:#888'>No significant difference</span>",
        }
        beh = behavior_map.get(timing.get("behavior", ""), "")
        out += (f"<h4>Method E — Behavioral Timing</h4>"
                f"<p>Baseline: <strong>{_h(timing.get('baseline_ms',''))}ms</strong> | "
                f"Complex avg: <strong>{_h(timing.get('complex_avg_ms',''))}ms</strong></p>"
                f"<p>Behavior: {beh}</p>")

    if protocol_tests:
        rows = ""
        for pt in protocol_tests:
            st = pt.get("status_code")
            st_str = str(st) if st is not None else pt.get("error", "err")[:30]
            sc = "color:#e94560" if st in (400, 403) else "color:#2a9d8f" if st == 200 else ""
            rows += (f"<tr><td>{_h(pt.get('test',''))}</td>"
                     f"<td style='{sc}'>{_h(st_str)}</td></tr>")
        out += ("<h4>Method F — Protocol Fingerprinting</h4><table><thead><tr>"
                "<th>Test</th><th>Status</th></tr></thead>"
                f"<tbody>{rows}</tbody></table>")

    challenges = challenge.get("challenges_found", [])
    if challenges:
        items = "".join(
            f"<li style='color:#f4a261'>&#9888; {_h(c)}</li>" for c in challenges
        )
        out += f"<h4>Method G — JS/CAPTCHA Challenges Detected</h4><ul>{items}</ul>"
    else:
        out += "<h4>Method G — JS/CAPTCHA Challenges</h4><p style='color:#888'>None detected.</p>"

    return out


def render_tech(data: dict) -> str:
    r = data.get("results", {})
    techs = r.get("technologies", [])
    server = r.get("server", {})

    stack = ", ".join(t.get("name", "") for t in techs[:6] if t.get("name"))
    out = f"<p><strong>Stack:</strong> {_h(stack)}</p>" if stack else ""

    if server and server.get("name"):
        sv = f"{server.get('name','')} {server.get('version') or ''}".strip()
        out += f"<p><strong>Server:</strong> {_h(sv)}</p>"

    if not techs:
        return out + "<p><em>No technologies detected.</em></p>"

    rows = ""
    for t in techs:
        ev = "<br>".join(_h(e) for e in t.get("evidence", [])[:3])
        rows += (f"<tr><td><strong>{_h(t.get('name',''))}</strong></td>"
                 f"<td>{_h(t.get('category',''))}</td>"
                 f"<td>{_h(t.get('version') or '')}</td>"
                 f"<td>{_h(t.get('confidence',''))}</td>"
                 f"<td style='font-size:.8em'>{ev}</td></tr>")

    hdr = ("<table><thead><tr>"
           "<th>Technology</th><th>Category</th><th>Version</th>"
           "<th>Confidence %</th><th>Evidence</th>"
           "</tr></thead><tbody>")
    return out + hdr + rows + "</tbody></table>"


def render_ssl(data: dict) -> str:
    r = data.get("results", {})
    grade = r.get("grade", "?")
    protocols = r.get("protocols", {})
    cert = r.get("certificate", {})
    hsts = r.get("hsts", {})
    weak = r.get("weak_ciphers", [])
    vulns = r.get("vulnerabilities", [])

    gc = ("#2a9d8f" if grade in ("A+","A")
          else "#f4a261" if grade == "B"
          else "#ff6b35" if grade == "C"
          else "#e94560")

    out = (f"<div style='text-align:center;margin:15px 0'>"
           f"<span style='font-size:4em;font-weight:bold;color:{gc}'>{_h(grade)}</span>"
           f"<p style='color:{gc}'>SSL/TLS Grade</p></div>")

    if protocols:
        rows = ""
        for proto, supported in protocols.items():
            tick = "<span style='color:#2a9d8f'>&#10003;</span>" if supported else "<span style='color:#e94560'>&#10007;</span>"
            warn_bg = "background:#3a1a1e" if (supported and proto in ("SSLv3","TLS 1.0","TLS 1.1")) else ""
            rows += f"<tr style='{warn_bg}'><td>{_h(proto)}</td><td>{tick}</td></tr>"
        out += ("<h4>Protocol Support</h4><table><thead><tr>"
                "<th>Protocol</th><th>Supported</th>"
                f"</tr></thead><tbody>{rows}</tbody></table>")

    if cert:
        ec = "color:#e94560" if (cert.get("expired") or
              (isinstance(cert.get("days_until_expiry"), int) and cert["days_until_expiry"] < 30)) else "color:#2a9d8f"
        ss_warn = " <span style='color:#e94560'>[SELF-SIGNED]</span>" if cert.get("self_signed") else ""
        out += (f"<h4>Certificate Details</h4><table><thead><tr>"
                f"<th>Field</th><th>Value</th></tr></thead><tbody>"
                f"<tr><td>Common Name</td><td>{_h(cert.get('subject_cn',''))}{ss_warn}</td></tr>"
                f"<tr><td>Issuer</td><td>{_h(cert.get('issuer',''))}</td></tr>"
                f"<tr><td>Expires</td><td style='{ec}'>{_h(cert.get('valid_until',''))}</td></tr>"
                f"<tr><td>Days Until Expiry</td><td style='{ec}'>{_h(cert.get('days_until_expiry',''))}</td></tr>"
                f"<tr><td>Self-Signed</td><td>{_h(cert.get('self_signed',False))}</td></tr>"
                f"<tr><td>Key Size</td><td>{_h(cert.get('key_size',''))}</td></tr>"
                f"</tbody></table>")

    if hsts:
        hsts_on = hsts.get("enabled", False)
        hc = "color:#2a9d8f" if hsts_on else "color:#e94560"
        out += f"<h4>HSTS</h4><p style='{hc}'><strong>{'Enabled' if hsts_on else 'Disabled'}</strong></p>"
        if hsts_on:
            out += (f"<table><thead><tr><th>Setting</th><th>Value</th></tr></thead><tbody>"
                    f"<tr><td>Max Age</td><td>{_h(hsts.get('max_age',''))}</td></tr>"
                    f"<tr><td>Include Subdomains</td><td>{_h(hsts.get('include_subdomains',''))}</td></tr>"
                    f"<tr><td>Preload</td><td>{_h(hsts.get('preload',''))}</td></tr>"
                    f"</tbody></table>")

    out += "<h4>Weak Ciphers</h4>"
    if weak:
        out += "<ul>" + "".join(f"<li style='color:#e94560'>{_h(c)}</li>" for c in weak) + "</ul>"
    else:
        out += "<p style='color:#2a9d8f'>No weak ciphers found.</p>"

    out += "<h4>Known Vulnerabilities</h4>"
    if vulns:
        out += "<ul>" + "".join(
            f"<li style='color:#e94560'><strong>{_h(v.get('id',''))}</strong>"
            f" [{_h(v.get('severity',''))}] — {_h(v.get('description',''))}</li>"
            for v in vulns
        ) + "</ul>"
    else:
        out += "<p style='color:#2a9d8f'>No known vulnerabilities detected.</p>"

    return out


def render_headers(data: dict) -> str:
    r = data.get("results", {})
    score = r.get("score", 0)
    grade = r.get("grade", "?")
    headers = r.get("headers", [])
    leakage = r.get("info_leakage", [])

    gc = ("#2a9d8f" if grade in ("A+","A","B")
          else "#f4a261" if grade == "C"
          else "#ff6b35" if grade == "D"
          else "#e94560")

    out = (f"<div style='text-align:center;margin:10px 0 20px'>"
           f"<span style='font-size:2.5em;font-weight:bold;color:{gc}'>{score}/100</span>"
           f"<span style='font-size:1.8em;color:{gc};margin-left:12px'>{_h(grade)}</span>"
           f"</div>")

    if headers:
        rows = ""
        for h in headers:
            present = h.get("present", False)
            sc = "color:#2a9d8f" if present else "color:#e94560"
            rb = "" if present else "background:#1e0a0a"
            rows += (f"<tr style='{rb}'>"
                     f"<td>{_h(h.get('name',''))}</td>"
                     f"<td style='{sc}'>{'Present' if present else 'Missing'}</td>"
                     f"<td style='font-size:.8em'>{_h((h.get('value') or '')[:60])}</td>"
                     f"<td>{_severity_badge(h.get('severity','Low'))}</td>"
                     f"<td style='font-size:.8em'>{_h(h.get('recommendation',''))}</td></tr>")
        out += ("<table><thead><tr>"
                "<th>Header</th><th>Status</th><th>Value</th>"
                "<th>Severity</th><th>Recommendation</th>"
                f"</tr></thead><tbody>{rows}</tbody></table>")

    if leakage:
        rows = ""
        for lk in leakage:
            rows += (f"<tr><td>{_h(lk.get('header',''))}</td>"
                     f"<td style='color:#f4a261'>{_h(lk.get('value',''))}</td>"
                     f"<td style='font-size:.85em'>{_h(lk.get('recommendation',''))}</td></tr>")
        out += ("<h4>Information Leakage</h4><table><thead><tr>"
                "<th>Header</th><th>Value</th><th>Recommendation</th>"
                f"</tr></thead><tbody>{rows}</tbody></table>")

    return out


def render_vuln(data: dict) -> str:
    r = data.get("results", {})
    cves      = r.get("cves", [])
    exploits  = r.get("exploits", [])
    summary   = r.get("summary", {})
    techs     = r.get("technologies", [])

    tech_map = {}
    for tech in techs:
        prod = tech.get("product", "")
        for cve in tech.get("cves", []):
            tech_map[cve.get("id", "")] = prod

    nc = summary.get("critical", 0)
    nh = summary.get("high", 0)
    nm = summary.get("medium", 0)
    nl = summary.get("low", 0)
    nexp = summary.get("with_exploits", 0)

    out = (f"<div style='display:flex;gap:12px;flex-wrap:wrap;margin-bottom:15px'>"
           f"<div style='background:#2a0a0e;padding:8px 16px;border-radius:4px;text-align:center'>"
           f"<div style='font-size:2em;color:#e94560;font-weight:bold'>{nc}</div><div>Critical</div></div>"
           f"<div style='background:#2a1a0e;padding:8px 16px;border-radius:4px;text-align:center'>"
           f"<div style='font-size:2em;color:#ff6b35;font-weight:bold'>{nh}</div><div>High</div></div>"
           f"<div style='background:#2a2a0e;padding:8px 16px;border-radius:4px;text-align:center'>"
           f"<div style='font-size:2em;color:#f4a261;font-weight:bold'>{nm}</div><div>Medium</div></div>"
           f"<div style='background:#0e2a1e;padding:8px 16px;border-radius:4px;text-align:center'>"
           f"<div style='font-size:2em;color:#2a9d8f;font-weight:bold'>{nl}</div><div>Low</div></div>"
           f"<div style='background:#1e0a2a;padding:8px 16px;border-radius:4px;text-align:center'>"
           f"<div style='font-size:2em;color:#e94560;font-weight:bold'>{nexp}</div><div>With Exploits</div></div>"
           f"</div>")

    if cves:
        rows = ""
        for cve in cves:
            sev = (cve.get("severity") or "UNKNOWN").upper()
            bg = ("background:#2a0a0e" if sev == "CRITICAL" else
                  "background:#2a1a0e" if sev == "HIGH" else
                  "background:#2a2a0e" if sev == "MEDIUM" else "")
            cid = cve.get("id", "")
            pub = _fmt_date(cve.get("published", ""))
            rows += (f"<tr style='{bg}'>"
                     f"<td><a href='{_h(cve.get('url','#'))}' target='_blank'>{_h(cid)}</a></td>"
                     f"<td>{_severity_badge(sev)}</td>"
                     f"<td>{_h(cve.get('cvss',''))}</td>"
                     f"<td>{_h(tech_map.get(cid,''))}</td>"
                     f"<td style='font-size:.8em'>{_h(cve.get('title','')[:100])}</td>"
                     f"<td style='font-size:.75em'>{_h(cve.get('source',''))}</td>"
                     f"<td style='font-size:.75em'>{_h(pub)}</td>"
                     f"<td style='font-size:.75em'>"
                     f"<a href='{_h(cve.get('url','#'))}' target='_blank'>NVD</a></td></tr>")
        out += ("<h4>CVE Findings</h4><table><thead><tr>"
                "<th>CVE ID</th><th>Severity</th><th>CVSS</th><th>Affected Tech</th>"
                "<th>Title</th><th>Source</th><th>Published</th><th>Link</th>"
                f"</tr></thead><tbody>{rows}</tbody></table>")

    if exploits:
        rows = ""
        for exp in exploits:
            eid = exp.get("id", "")
            rows += (f"<tr>"
                     f"<td>{_h(eid)}</td>"
                     f"<td style='font-size:.85em'>{_h(exp.get('title','')[:80])}</td>"
                     f"<td>{_h(exp.get('type',''))}</td>"
                     f"<td>{_h(exp.get('platform',''))}</td>"
                     f"<td>{_h(exp.get('date',''))}</td>"
                     f"<td><a href='{_h(exp.get('url','#'))}' target='_blank'>EDB-{_h(eid)}</a></td></tr>")
        out += ("<h4>Exploit-DB Entries</h4><table><thead><tr>"
                "<th>EDB-ID</th><th>Title</th><th>Type</th>"
                "<th>Platform</th><th>Date</th><th>Link</th>"
                f"</tr></thead><tbody>{rows}</tbody></table>")

    if not cves and not exploits:
        out += "<p><em>No vulnerabilities found.</em></p>"

    return out


def render_dns(data: dict) -> str:
    r = data.get("results", {})
    records  = r.get("records", {})
    zt       = r.get("zone_transfers", [])
    email    = r.get("email_security", {})
    summary  = r.get("summary", {})

    out = "<h4>DNS Records</h4>"
    all_recs = [(rt, str(v)) for rt, vals in records.items() if vals for v in vals]

    if all_recs:
        rows = "".join(f"<tr><td><strong>{_h(rt)}</strong></td><td>{_h(v)}</td><td>—</td></tr>"
                       for rt, v in all_recs)
        out += ("<table><thead><tr><th>Type</th><th>Value</th><th>TTL</th></tr></thead>"
                f"<tbody>{rows}</tbody></table>")
    else:
        out += "<p><em>No records found.</em></p>"

    zt_vuln = summary.get("zone_transfer_vulnerable", False)
    out += "<h4>Zone Transfer</h4>"
    if zt_vuln:
        out += "<p style='color:#e94560'><strong>VULNERABLE — Zone transfer allowed!</strong></p>"
    else:
        out += "<p style='color:#2a9d8f'>Not vulnerable to zone transfer.</p>"

    if zt:
        rows = "".join(
            f"<tr><td>{_h(z.get('nameserver',''))}</td>"
            f"<td style='{'color:#e94560' if z.get('vulnerable') else 'color:#2a9d8f'}'>"
            f"{'VULNERABLE (' + str(len(z.get('records',[]))) + ' records leaked)' if z.get('vulnerable') else 'Refused (secure)'}"
            f"</td></tr>"
            for z in zt
        )
        out += ("<table><thead><tr><th>NS Server</th><th>Result</th></tr></thead>"
                f"<tbody>{rows}</tbody></table>")

    if email:
        spf   = email.get("spf", {})
        dmarc = email.get("dmarc", {})
        dkim  = email.get("dkim", {})

        def gc(g):
            return ("#2a9d8f" if g in ("A","B") else
                    "#f4a261" if g == "C" else
                    "#ff6b35" if g == "D" else "#e94560")

        sg = spf.get("grade","?")
        dg = dmarc.get("grade","?")
        dk_found = dkim.get("found", False)

        out += ("<h4>Email Security</h4><table><thead><tr>"
                "<th>Protocol</th><th>Grade</th><th>Record</th><th>Details</th>"
                "</tr></thead><tbody>"
                f"<tr><td>SPF</td>"
                f"<td style='color:{gc(sg)};font-weight:bold'>{_h(sg)}</td>"
                f"<td style='font-size:.75em'>{_h(spf.get('record') or 'Not found')}</td>"
                f"<td>{_h(spf.get('description',''))}</td></tr>"
                f"<tr><td>DMARC</td>"
                f"<td style='color:{gc(dg)};font-weight:bold'>{_h(dg)}</td>"
                f"<td style='font-size:.75em'>{_h(dmarc.get('record') or 'Not found')}</td>"
                f"<td>{_h(dmarc.get('description',''))}</td></tr>"
                f"<tr><td>DKIM</td>"
                f"<td style='color:{'#2a9d8f' if dk_found else '#e94560'};font-weight:bold'>"
                f"{'Found' if dk_found else 'Not Found'}</td>"
                f"<td style='font-size:.75em'>{_h(dkim.get('record') or 'Not found')}</td>"
                f"<td>Selector: {_h(dkim.get('selector') or '—')}</td></tr>"
                "</tbody></table>")

    return out


def render_cloud(data: dict) -> str:
    r = data.get("results", {})
    buckets = r.get("found_buckets", [])
    names   = r.get("bucket_names", [])
    total_tested = len(names) if names else "?"
    public_count = sum(1 for b in buckets if b.get("public"))

    pc = "#e94560" if public_count else "#2a9d8f"
    out = (f"<p><strong>Buckets Found:</strong> {len(buckets)} out of {total_tested} tested | "
           f"<strong>Public:</strong> <span style='color:{pc}'>{public_count}</span></p>")

    if not buckets:
        return out + "<p><em>No cloud buckets found.</em></p>"

    rows = ""
    for b in buckets:
        pub = b.get("public", False)
        rb  = "background:#2a0a0e" if pub else ""
        sev = b.get("severity", "Low")
        pub_txt = "<span style='color:#e94560'>Public</span>" if pub else "<span style='color:#888'>Private</span>"
        name = b.get("bucket", b.get("name", ""))
        rows += (f"<tr style='{rb}'>"
                 f"<td>{_h(b.get('provider',''))}</td>"
                 f"<td>{_h(name)}</td>"
                 f"<td style='font-size:.75em'><a href='{_h(b.get('url','#'))}' target='_blank'>"
                 f"{_h(b.get('url','')[:60])}</a></td>"
                 f"<td>{pub_txt}</td>"
                 f"<td>{_severity_badge(sev)}</td></tr>")

    out += ("<table><thead><tr>"
            "<th>Provider</th><th>Bucket Name</th><th>URL</th>"
            "<th>Public</th><th>Severity</th>"
            f"</tr></thead><tbody>{rows}</tbody></table>")
    return out


def render_httpmethods(data: dict) -> str:
    r = data.get("results", {})
    results_list = r.get("results", [])
    allow_header = r.get("allow_header_methods", [])
    dangerous = r.get("dangerous_allowed", [])
    xst = r.get("xst_vulnerable", False)
    iis_debug = r.get("iis_debug_enabled", False)
    summary = r.get("summary", {})
    total = r.get("methods_tested", len(results_list))

    n_allowed   = summary.get("confirmed", 0)
    n_forbidden = summary.get("denied", 0)
    n_dangerous = summary.get("dangerous_confirmed_count", 0)

    danger_color = "#e94560" if n_dangerous > 0 else "#2a9d8f"
    out = (f"<p><strong>Methods Tested:</strong> {total} | "
           f"<strong>Allowed:</strong> {n_allowed} | "
           f"<strong>Forbidden:</strong> {n_forbidden} | "
           f"<strong style='color:{danger_color}'>Dangerous Allowed:</strong> "
           f"<span style='color:{danger_color}'>{n_dangerous}</span></p>")

    if xst:
        out += "<p style='color:#e94560'>&#9888; <strong>XST Vulnerable</strong> — TRACE reflects request headers (Cross-Site Tracing)</p>"
    if iis_debug:
        out += "<p style='color:#e94560'>&#9888; <strong>IIS DEBUG Enabled</strong> — Potential Remote Code Execution vector</p>"

    if not results_list:
        return out + "<p><em>No method tests recorded.</em></p>"

    rows = ""
    for entry in results_list:
        method = entry.get("method", "")
        status = entry.get("status_code")
        rt     = entry.get("response_time_ms", "")
        cls    = entry.get("classification", "")
        risk   = entry.get("risk", "Info")
        notes  = entry.get("notes", "")
        is_dangerous = method in dangerous

        if is_dangerous:
            rb = "background:#2a0a0e"
        elif cls == "confirmed":
            rb = "background:#0a2a0e"
        else:
            rb = ""

        if status is not None and 200 <= status < 300:
            sc = "color:#2a9d8f;font-weight:bold"
        elif status in (403, 405):
            sc = "color:#888"
        elif status is not None and status >= 500:
            sc = "color:#ff6b35"
        else:
            sc = ""

        cls_map = {
            "confirmed":   "<span style='color:#2a9d8f'>confirmed</span>",
            "unconfirmed": "<span style='color:#f4a261'>unconfirmed</span>",
            "denied":      "<span style='color:#888'>denied</span>",
            "redirect":    "<span style='color:#f4a261'>redirect</span>",
            "not_found":   "<span style='color:#666'>not found</span>",
            "error":       "<span style='color:#ff6b35'>error</span>",
            "no_response": "<span style='color:#666'>no response</span>",
        }
        cls_html = cls_map.get(cls, _h(cls))

        danger_flag = " &#9888;" if is_dangerous else ""
        status_str = str(status) if status is not None else "—"

        rows += (f"<tr style='{rb}'>"
                 f"<td><strong>{_h(method)}</strong>{danger_flag}</td>"
                 f"<td style='{sc}'>{_h(status_str)}</td>"
                 f"<td>{_h(str(rt))}ms</td>"
                 f"<td>{cls_html}</td>"
                 f"<td>{_severity_badge(risk)}</td>"
                 f"<td style='font-size:.8em'>{_h(notes[:80])}</td></tr>")

    out += ("<table><thead><tr>"
            "<th>Method</th><th>Status</th><th>Time</th>"
            "<th>Classification</th><th>Risk</th><th>Notes</th>"
            f"</tr></thead><tbody>{rows}</tbody></table>")

    if allow_header:
        out += (f"<h4>Allow Header Methods</h4>"
                f"<p>{_h(', '.join(allow_header))}</p>")

    if dangerous:
        items = "".join(f"<li style='color:#e94560'>&#9888; {_h(m)}</li>" for m in dangerous)
        out += f"<h4>Dangerous Methods Allowed</h4><ul>{items}</ul>"

    return out


SECTION_RENDERERS = {
    "portscan":      render_portscan,
    "servicedetect": render_servicedetect,
    "subdomain":     render_subdomain,
    "dirbuster":     render_dirbuster,
    "waf":           render_waf,
    "tech":          render_tech,
    "ssl":           render_ssl,
    "vuln":          render_vuln,
    "dns":           render_dns,
    "headers":       render_headers,
    "cloud":         render_cloud,
    "httpmethods":   render_httpmethods,
}

CSS = """
* { box-sizing: border-box; margin: 0; padding: 0; }
body {
    background: #1a1a2e;
    color: #e0e0e0;
    font-family: 'Courier New', monospace;
    font-size: 14px;
    line-height: 1.5;
}
.header {
    background: #16213e;
    padding: 25px 20px;
    text-align: center;
    border-bottom: 2px solid #e94560;
}
.header h1 { color: #e94560; font-size: 2.5em; letter-spacing: 4px; margin-bottom: 5px; }
.header .subtitle { color: #aaa; font-size: .9em; margin-bottom: 8px; }
.header .meta { color: #ccc; font-size: .85em; }
.nav {
    position: fixed;
    left: 0; top: 0;
    width: 200px; height: 100%;
    background: #0f3460;
    overflow-y: auto;
    z-index: 1000;
    padding-top: 10px;
}
.nav .logo {
    color: #e94560;
    font-size: 1.1em;
    font-weight: bold;
    padding: 12px 10px;
    border-bottom: 1px solid #1a4a80;
    text-align: center;
    letter-spacing: 2px;
}
.nav a {
    display: block;
    padding: 8px 12px;
    color: #e0e0e0;
    text-decoration: none;
    font-size: .82em;
    border-bottom: 1px solid #1a4a80;
}
.nav a:hover { background: #e94560; color: white; }
.content { margin-left: 220px; }
.section {
    margin: 15px;
    padding: 15px;
    background: #16213e;
    border-radius: 8px;
    border: 1px solid #1a3060;
}
.section h2 {
    color: #e94560;
    font-size: 1.2em;
    margin-bottom: 12px;
    padding-bottom: 8px;
    border-bottom: 1px solid #2a4070;
}
.section h4 {
    color: #aaa;
    font-size: .85em;
    margin: 12px 0 6px;
    text-transform: uppercase;
    letter-spacing: 1px;
}
table { border-collapse: collapse; width: 100%; margin: 8px 0; font-size: .85em; }
th { background: #0f3460; color: #e94560; padding: 8px; text-align: left; border: 1px solid #333; font-weight: bold; }
td { border: 1px solid #333; padding: 6px 8px; vertical-align: top; }
tr:nth-child(even) td { background: #131326; }
a { color: #6ba4e0; text-decoration: none; }
a:hover { text-decoration: underline; }
.severity-critical { background: #e94560; color: white; padding: 2px 8px; border-radius: 4px; font-size: .8em; white-space: nowrap; }
.severity-high     { background: #ff6b35; color: white; padding: 2px 8px; border-radius: 4px; font-size: .8em; white-space: nowrap; }
.severity-medium   { background: #f4a261; color: black; padding: 2px 8px; border-radius: 4px; font-size: .8em; white-space: nowrap; }
.severity-low      { background: #2a9d8f; color: white; padding: 2px 8px; border-radius: 4px; font-size: .8em; white-space: nowrap; }
.severity-info     { background: #4a4a6a; color: #ccc;  padding: 2px 8px; border-radius: 4px; font-size: .8em; white-space: nowrap; }
p { margin: 6px 0; }
ul, ol { margin: 6px 0 6px 20px; }
li { margin: 3px 0; }
"""


def generate_html_report(reports_dir: str, target_domain: str) -> str:
    found_reports = find_module_reports(reports_dir, target_domain)
    score, risk_label, critical_findings = compute_risk_score(found_reports)
    stats = get_quick_stats(found_reports)

    now = datetime.now()
    scan_date = now.strftime("%Y-%m-%d %H:%M:%S")
    timestamp = now.strftime("%Y%m%d_%H%M%S")
    score_color = _score_color(score)

    nav_html = '<div class="logo">&#9889; IronStrike</div>\n'
    nav_html += '<a href="#summary">&#128202; Executive Summary</a>\n'
    for sid, prefixes, dname in MODULES:
        badge = ('&#10003; ' if sid in found_reports else '&#10007; ')
        bc    = "color:#2a9d8f" if sid in found_reports else "color:#e94560"
        nav_html += (f'<a href="#{sid}">'
                     f'<span style="{bc}">{badge}</span>'
                     f'{_h(dname)}</a>\n')

    if critical_findings:
        crit_html = ("<ul style='color:#e94560;margin:5px 0'>"
                     + "".join(f"<li>{_h(f)}</li>" for f in critical_findings)
                     + "</ul>")
    else:
        crit_html = "<p style='color:#2a9d8f'>No critical findings detected.</p>"

    def _st(key, color=""):
        v = _h(stats[key])
        return f"<td style='text-align:center;{color}'>{v}</td>"

    cve_color  = "color:#e94560" if stats["cves"]    not in ("—","0") else ""
    exp_color  = "color:#ff6b35" if stats["exploits"] not in ("—","0") else ""

    stats_table = ("<table><thead><tr>"
                   "<th>Open Ports</th><th>Subdomains</th><th>Directories</th><th>CVEs Found</th>"
                   "<th>Exploits</th><th>WAF Detected</th><th>SSL Grade</th><th>Headers Score</th>"
                   "</tr></thead><tbody><tr>"
                   + _st("open_ports") + _st("subdomains") + _st("directories")
                   + _st("cves", cve_color) + _st("exploits", exp_color)
                   + _st("waf_detected") + _st("ssl_grade") + _st("headers_score")
                   + "</tr></tbody></table>")

    module_sections = ""
    for sid, prefixes, dname in MODULES:
        if sid in found_reports:
            _, filepath = found_reports[sid]
            data = _load_report(filepath)
            if data:
                renderer = SECTION_RENDERERS.get(sid)
                try:
                    content = renderer(data) if renderer else "<p><em>No renderer.</em></p>"
                except Exception as e:
                    content = f"<p style='color:#e94560'>Render error: {_h(str(e))}</p>"
                scanned_at = _fmt_date(data.get("scan_info", {}).get("timestamp", ""))
            else:
                content = "<p style='color:#e94560'>Failed to load report data.</p>"
                scanned_at = ""
        else:
            content = ("<p style='color:#666;font-style:italic'>"
                       "Module not scanned. Run this module to see results here.</p>")
            scanned_at = ""

        ts_badge = (f"<span style='font-size:.7em;color:#666;margin-left:12px'>"
                    f"Scanned: {_h(scanned_at)}</span>" if scanned_at
                    else "<span style='font-size:.7em;color:#444;margin-left:12px'>Not scanned</span>")

        module_sections += (f'<div class="section" id="{sid}">'
                            f'<h2>{_h(dname)}{ts_badge}</h2>'
                            f'{content}</div>\n')

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1.0">
<title>IronStrike Report &mdash; {_h(target_domain)}</title>
<style>{CSS}</style>
</head>
<body>

<nav class="nav">
{nav_html}
</nav>

<div class="content">

<div class="header">
  <h1>IronStrike</h1>
  <p class="subtitle">Advanced Penetration Testing &amp; Reconnaissance</p>
  <p class="meta">
    <strong>Target:</strong> {_h(target_domain)} &nbsp;|&nbsp;
    <strong>Scan Date:</strong> {_h(scan_date)} &nbsp;|&nbsp;
    <strong>Modules Run:</strong> {len(found_reports)}/{len(MODULES)}
  </p>
</div>

<div class="section" id="summary">
  <h2>Executive Summary</h2>
  <div style="display:flex;align-items:flex-start;gap:30px;flex-wrap:wrap;margin-bottom:15px">
    <div style="text-align:center;min-width:100px">
      <div style="font-size:4em;font-weight:bold;color:{score_color};line-height:1">{score}</div>
      <div style="font-size:.85em;color:{score_color};font-weight:bold">{_h(risk_label)}</div>
      <div style="font-size:.75em;color:#888">Risk Score</div>
    </div>
    <div style="flex:1;min-width:200px">
      <h4 style="color:#e94560">Critical Findings</h4>
      {crit_html}
    </div>
  </div>
  {stats_table}
</div>

{module_sections}

</div>
</body>
</html>"""

    safe_domain = target_domain.replace("/", "_").replace(":", "_")
    filename  = f"ironstrike_report_{safe_domain}_{timestamp}.html"
    filepath  = os.path.join(reports_dir, filename)

    os.makedirs(reports_dir, exist_ok=True)
    with open(filepath, "w", encoding="utf-8") as f:
        f.write(html)

    return filepath


if __name__ == "__main__":
    import sys
    if len(sys.argv) == 3:
        path = generate_html_report(sys.argv[1], sys.argv[2])
        print(f"Report saved: {path}")
    else:
        print("Usage: python generate_report.py <reports_dir> <domain>")
