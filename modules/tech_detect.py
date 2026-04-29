"""Module 6: Technology fingerprinting — 12-vector detection engine."""

import base64
import json
import re
from pathlib import Path
from urllib.parse import urljoin, urlparse

from bs4 import BeautifulSoup
import urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

FAVICON_HASHES = {
    -1137838043: "Spring Boot",
    116323821:   "Grafana",
    -1293291467: "Apache Tomcat",
    -1166125415: "GitLab",
    81586312:    "Jenkins",
    -1949998867: "WordPress",
    1354567743:  "Jira",
}

ERROR_PAGE_SIGNATURES = {
    "Apache": [
        r"Apache/[\d.]+ Server at",
        r"Apache HTTP Server",
    ],
    "Nginx": [
        r"<title>404 Not Found</title>\s*<hr><center>nginx",
        r"nginx/[\d.]+",
    ],
    "IIS": [
        r"IIS Windows Server",
        r"Microsoft-IIS/[\d.]+",
        r"HTTP Error 404",
    ],
    "Tomcat": [
        r"Apache Tomcat/[\d.]+",
        r"The origin server did not find a current representation",
    ],
    "Express.js": [
        r"Cannot GET /",
        r"Express",
    ],
    "Django": [
        r"Django tried these URL patterns",
        r"Page not found \(404\)",
        r"Using the URLconf defined in",
    ],
    "Flask": [
        r"Werkzeug Debugger",
        r"werkzeug",
        r"The requested URL was not found on the server",
    ],
    "Spring": [
        r"Whitelabel Error Page",
        r"There was an unexpected error",
    ],
    "Laravel": [
        r"Sorry, the page you are looking for could not be found",
        r"laravel",
    ],
}

LINK_URL_PATTERNS = [
    (r"fonts\.googleapis\.com",          "Google Fonts"),
    (r"use\.typekit\.net",               "Adobe Typekit"),
    (r"cdn\.jsdelivr\.net",              "jsDelivr"),
    (r"unpkg\.com",                      "unpkg"),
    (r"cdnjs\.cloudflare\.com",          "cdnjs"),
    (r"stackpath\.bootstrapcdn\.com",    "Bootstrap"),
    (r"maxcdn\.bootstrapcdn\.com",       "Bootstrap"),
    (r"ajax\.googleapis\.com/ajax/libs/jquery", "jQuery"),
    (r"code\.jquery\.com",               "jQuery"),
    (r"ajax\.cloudflare\.com",           "Cloudflare"),
    (r"static\.cloudflareinsights\.com", "Cloudflare Insights"),
    (r"js\.stripe\.com",                 "Stripe"),
    (r"js\.hs-scripts\.com",             "HubSpot"),
    (r"widget\.intercom\.io",            "Intercom"),
    (r"plausible\.io/js",                "Plausible Analytics"),
    (r"browser\.sentry-cdn\.com",        "Sentry"),
    (r"cdn\.logrocket\.io",              "LogRocket"),
    (r"global\.oktacdn\.com",            "Okta"),
    (r"cdn\.auth0\.com",                 "Auth0"),
    (r"challenges\.cloudflare\.com/turnstile", "Cloudflare Turnstile"),
]

HEADER_COMBO_SIGNATURES = [
    {
        "require": {"X-Request-Id": None, "X-Runtime": None},
        "exclude": {},
        "tech": "Ruby on Rails",
        "note": "X-Request-Id + X-Runtime header combo",
    },
    {
        "require": {"X-Request-Id": None, "X-Response-Time": None},
        "exclude": {"X-Runtime": None},
        "tech": "Node.js",
        "note": "X-Request-Id + X-Response-Time (no X-Runtime)",
    },
    {
        "require": {"X-Powered-By": r"Next\.js"},
        "exclude": {},
        "tech": "Next.js",
        "note": "X-Powered-By: Next.js",
    },
    {
        "require": {"Server": r"[Cc]owboy", "X-Request-Id": None},
        "exclude": {},
        "tech": "Phoenix",
        "note": "Server: Cowboy + X-Request-Id",
    },
    {
        "require": {"X-Drupal-Dynamic-Cache": None},
        "exclude": {},
        "tech": "Drupal",
        "note": "X-Drupal-Dynamic-Cache header",
    },
    {
        "require": {"X-Wp-Total": None},
        "exclude": {},
        "tech": "WordPress",
        "note": "X-Wp-Total (WordPress REST API)",
    },
    {
        "require": {"X-Shopify-Request-Id": None},
        "exclude": {},
        "tech": "Shopify",
        "note": "X-Shopify-Request-Id header",
    },
    {
        "require": {"X-Magento-Cache-Debug": None},
        "exclude": {},
        "tech": "Magento",
        "note": "X-Magento-Cache-Debug header",
    },
    {
        "require": {"X-Joomla-Token": None},
        "exclude": {},
        "tech": "Joomla",
        "note": "X-Joomla-Token header",
    },
]

GENERATOR_HEADER_MAP = {
    "drupal":     "Drupal",
    "wordpress":  "WordPress",
    "joomla":     "Joomla",
    "typo3":      "TYPO3",
    "ghost":      "Ghost",
    "gatsby":     "Gatsby",
    "hugo":       "Hugo",
    "jekyll":     "Jekyll",
    "webflow":    "Webflow",
    "squarespace":"Squarespace",
    "wix":        "Wix",
}

JS_GLOBALS = [
    (r"window\.wp\b",          "WordPress"),
    (r"window\.Drupal\b",      "Drupal"),
    (r"window\.Joomla\b",      "Joomla"),
    (r"window\.Rails\b",       "Ruby on Rails"),
    (r"window\.Laravel\b",     "Laravel"),
    (r"window\.__NUXT__\b",    "Nuxt.js"),
    (r"window\.__NEXT_DATA__\b","Next.js"),
    (r"window\.angular\b",     "Angular"),
    (r"window\.React\b",       "React"),
    (r"window\.Vue\b",         "Vue.js"),
    (r"window\.Stripe\b",      "Stripe"),
    (r"window\.paypal\b",      "PayPal"),
    (r"window\.grecaptcha\b",  "reCAPTCHA"),
    (r"window\.hj\b",          "Hotjar"),
    (r"window\.analytics\b",   "Segment"),
    (r"window\.mixpanel\b",    "Mixpanel"),
    (r"window\.amplitude\b",   "Amplitude"),
    (r"window\.Intercom\b",    "Intercom"),
    (r"window\.zE\b",          "Zendesk"),
    (r"window\.drift\b",       "Drift"),
    (r"window\._hsq\b",        "HubSpot"),
    (r"window\.fbq\b",         "Facebook Pixel"),
    (r"window\.dataLayer\b",   "Google Tag Manager"),
]

ROBOTS_DISALLOW_MAP = [
    (r"/wp-admin/",       "WordPress"),
    (r"/wp-content/",     "WordPress"),
    (r"/wp-includes/",    "WordPress"),
    (r"/administrator/",  "Joomla"),
    (r"/typo3/",          "TYPO3"),
    (r"/umbraco/",        "Umbraco"),
    (r"/admin/content",   "Concrete CMS"),
    (r"/xenforo/",        "XenForo"),
    (r"/sites/default/",  "Drupal"),
    (r"/craft/",          "Craft CMS"),
    (r"/kentico/",        "Kentico"),
    (r"/sitecore/",       "Sitecore"),
    (r"/sitefinity/",     "Sitefinity"),
    (r"/DotNetNuke/",     "DotNetNuke"),
]

SITEMAP_LOC_MAP = [
    (r"/\?p=\d+",         "WordPress"),
    (r"/wp-content/",     "WordPress"),
    (r"/node/\d+",        "Drupal"),
    (r"/index\.php\?option=com_", "Joomla"),
    (r"/typo3/",          "TYPO3"),
]


def _load_tech_db() -> dict:
    db_path = Path(__file__).parent.parent / "wordlists" / "technologies.json"
    try:
        with open(db_path, "r", encoding="utf-8") as f:
            data = json.load(f)
        return data.get("technologies", {})
    except Exception:
        return {}


def _extract_version(pattern: str, text: str) -> str | None:
    if "(" not in pattern:
        return None
    try:
        m = re.search(pattern, text, re.IGNORECASE)
        if m and m.lastindex:
            return m.group(1)
    except re.error:
        pass
    return None


def _extract_semver(text: str) -> str | None:
    m = re.search(r"([\d]+\.[\d]+\.?[\d]*)", text)
    return m.group(1) if m else None


def _check_headers(tech_name: str, tech: dict, resp_headers: dict) -> tuple[int, list, str | None]:
    conf = 0
    evidence = []
    version = None
    for hdr, pattern in tech.get("headers", {}).items():
        actual = next((v for k, v in resp_headers.items() if k.lower() == hdr.lower()), None)
        if actual is None:
            continue
        if not pattern:
            conf += 50
            evidence.append(f"Header: {hdr}: {actual[:60]}")
        else:
            try:
                m = re.search(pattern, actual, re.IGNORECASE)
                if m:
                    conf += 50
                    evidence.append(f"Header: {hdr}: {actual[:60]}")
                    if m.lastindex and not version:
                        version = m.group(1)
            except re.error:
                if pattern.lower() in actual.lower():
                    conf += 50
                    evidence.append(f"Header: {hdr}: {actual[:60]}")
    return conf, evidence, version


def _check_cookies(tech_name: str, tech: dict, resp_cookies: dict) -> tuple[int, list]:
    conf = 0
    evidence = []
    for cookie_prefix in tech.get("cookies", {}):
        for c_name in resp_cookies:
            if c_name.lower().startswith(cookie_prefix.lower()) or c_name == cookie_prefix:
                conf += 40
                evidence.append(f"Cookie: {c_name}")
                break
    return conf, evidence


def _check_html(tech_name: str, tech: dict, html_body: str) -> tuple[int, list, str | None]:
    conf = 0
    evidence = []
    version = None
    for pattern in tech.get("html", []):
        try:
            m = re.search(pattern, html_body, re.IGNORECASE)
            if m:
                conf += 30
                snippet = m.group(0)[:60]
                evidence.append(f"Body: {snippet}")
                if m.lastindex and not version:
                    version = m.group(1)
        except re.error:
            if pattern in html_body:
                conf += 30
                evidence.append(f"Body: {pattern[:40]}")
    return conf, evidence, version


def _check_meta(tech_name: str, tech: dict, soup) -> tuple[int, list, str | None]:
    conf = 0
    evidence = []
    version = None
    for meta_name, pattern in tech.get("meta", {}).items():
        tag = soup.find("meta", attrs={"name": meta_name})
        if not tag:
            continue
        content = tag.get("content", "")
        if not content:
            continue
        if not pattern:
            conf += 60
            evidence.append(f"Meta: {meta_name}={content[:60]}")
        else:
            try:
                m = re.search(pattern, content, re.IGNORECASE)
                if m:
                    conf += 60
                    evidence.append(f"Meta: {meta_name}={content[:60]}")
                    if m.lastindex and not version:
                        version = m.group(1)
                    if not version:
                        version = _extract_semver(content)
            except re.error:
                if pattern.lower() in content.lower():
                    conf += 60
                    evidence.append(f"Meta: {meta_name}={content[:60]}")
                    if not version:
                        version = _extract_semver(content)
    return conf, evidence, version


def _check_scripts(tech_name: str, tech: dict, soup) -> tuple[int, list, str | None]:
    conf = 0
    evidence = []
    version = None
    script_patterns = tech.get("scripts", [])
    if not script_patterns:
        return 0, [], None

    srcs = [tag["src"] for tag in soup.find_all("script", src=True)]
    srcs += [tag["href"] for tag in soup.find_all("link", href=True)]

    for pattern in script_patterns:
        for src in srcs:
            try:
                m = re.search(pattern, src, re.IGNORECASE)
                if m:
                    conf += 50
                    evidence.append(f"Script: {src[:80]}")
                    if m.lastindex and not version:
                        version = m.group(1)
                    break
            except re.error:
                pass
    return conf, evidence, version


def _check_url_ext(tech_name: str, tech: dict, url: str) -> tuple[int, list]:
    conf = 0
    evidence = []
    path = urlparse(url).path.lower()
    for ext in tech.get("url_ext", []):
        if path.endswith(ext):
            conf += 40
            evidence.append(f"URL extension: {ext}")
    return conf, evidence


def _get_favicon_hash(target: str, session, timeout: int) -> tuple[int | None, str | None]:
    try:
        import mmh3
    except ImportError:
        return None, None
    parsed = urlparse(target)
    favicon_url = f"{parsed.scheme}://{parsed.netloc}/favicon.ico"
    try:
        resp = session.get(favicon_url, timeout=timeout)
        if resp.status_code == 200 and resp.content:
            b64 = base64.encodebytes(resp.content)
            hash_val = mmh3.hash(b64)
            return hash_val, FAVICON_HASHES.get(hash_val)
    except Exception:
        pass
    return None, None


def _check_error_page(target: str, session, timeout: int) -> list:
    found = []
    try:
        resp = session.get(
            urljoin(target, "/ironstrike_404_probe_xyz_9876"),
            timeout=timeout,
            allow_redirects=False,
        )
        body = resp.text
        for tech_name, patterns in ERROR_PAGE_SIGNATURES.items():
            for pattern in patterns:
                try:
                    if re.search(pattern, body, re.IGNORECASE):
                        found.append((tech_name, f"Error page: {pattern[:50]}"))
                        break
                except re.error:
                    pass
    except Exception:
        pass
    return found


def _check_link_hints(resp_headers: dict, soup) -> list[dict]:
    detections = []
    urls_seen: list[str] = []

    link_hdr = next((v for k, v in resp_headers.items() if k.lower() == "link"), "")
    if link_hdr:
        urls_seen.extend(re.findall(r"<([^>]+)>", link_hdr))

    for tag in soup.find_all("link", href=True):
        urls_seen.append(tag["href"])

    matched_techs: set[str] = set()
    for url in urls_seen:
        for pattern, tech_name in LINK_URL_PATTERNS:
            if tech_name in matched_techs:
                continue
            try:
                if re.search(pattern, url, re.IGNORECASE):
                    detections.append({
                        "name": tech_name,
                        "version": None,
                        "category": "CDN",
                        "confidence": 60,
                        "evidence": [f"Link hint: {url[:80]}"],
                    })
                    matched_techs.add(tech_name)
            except re.error:
                pass

    return detections


def _check_header_combos(resp_headers: dict) -> list[dict]:
    detections = []
    headers_lower = {k.lower(): v for k, v in resp_headers.items()}

    for sig in HEADER_COMBO_SIGNATURES:
        match = True
        evidence_parts = []
        for hdr, pattern in sig["require"].items():
            actual = headers_lower.get(hdr.lower())
            if actual is None:
                match = False
                break
            if pattern and not re.search(pattern, actual, re.IGNORECASE):
                match = False
                break
            evidence_parts.append(f"{hdr}: {actual[:50]}")

        if not match:
            continue

        for hdr, pattern in sig.get("exclude", {}).items():
            actual = headers_lower.get(hdr.lower())
            if actual is not None:
                if pattern is None or re.search(pattern, actual, re.IGNORECASE):
                    match = False
                    break

        if match:
            detections.append({
                "name": sig["tech"],
                "version": None,
                "category": "Framework",
                "confidence": 55,
                "evidence": [f"Header combo: {sig['note']}"],
            })

    x_gen = headers_lower.get("x-generator", "")
    if x_gen:
        for keyword, tech_name in GENERATOR_HEADER_MAP.items():
            if keyword in x_gen.lower():
                ver = _extract_semver(x_gen)
                detections.append({
                    "name": tech_name,
                    "version": ver,
                    "category": "CMS",
                    "confidence": 70,
                    "evidence": [f"X-Generator: {x_gen[:60]}"],
                })
                break

    return detections


def _check_js_globals(html_body: str) -> list[dict]:
    detections = []
    matched: set[str] = set()
    for pattern, tech_name in JS_GLOBALS:
        if tech_name in matched:
            continue
        try:
            m = re.search(pattern, html_body)
            if m:
                detections.append({
                    "name": tech_name,
                    "version": None,
                    "category": "JavaScript Library",
                    "confidence": 50,
                    "evidence": [f"JS global: {m.group(0)}"],
                })
                matched.add(tech_name)
        except re.error:
            pass
    return detections


def _check_robots_sitemap(target: str, session, timeout: int) -> list[dict]:
    detections = []
    parsed = urlparse(target)
    base = f"{parsed.scheme}://{parsed.netloc}"

    try:
        resp = session.get(f"{base}/robots.txt", timeout=timeout, allow_redirects=True)
        if resp.status_code == 200:
            body = resp.text
            matched: set[str] = set()
            for line in body.splitlines():
                line_stripped = line.strip()
                if line_stripped.lower().startswith("disallow:"):
                    path_part = line_stripped[len("disallow:"):].strip()
                    for pattern, tech_name in ROBOTS_DISALLOW_MAP:
                        if tech_name in matched:
                            continue
                        if re.search(pattern, path_part, re.IGNORECASE):
                            detections.append({
                                "name": tech_name,
                                "version": None,
                                "category": "CMS",
                                "confidence": 50,
                                "evidence": [f"robots.txt Disallow: {path_part[:60]}"],
                            })
                            matched.add(tech_name)
    except Exception:
        pass

    try:
        resp = session.get(f"{base}/sitemap.xml", timeout=timeout, allow_redirects=True)
        if resp.status_code == 200:
            body = resp.text
            matched_sitemap: set[str] = set()
            for m in re.finditer(r"<loc>([^<]+)</loc>", body, re.IGNORECASE):
                loc = m.group(1)
                for pattern, tech_name in SITEMAP_LOC_MAP:
                    if tech_name in matched_sitemap:
                        continue
                    if re.search(pattern, loc, re.IGNORECASE):
                        detections.append({
                            "name": tech_name,
                            "version": None,
                            "category": "CMS",
                            "confidence": 45,
                            "evidence": [f"sitemap.xml loc: {loc[:60]}"],
                        })
                        matched_sitemap.add(tech_name)
    except Exception:
        pass

    return detections


def _enrich_wordpress_version(target: str, session, timeout: int) -> str | None:
    parsed = urlparse(target)
    base = f"{parsed.scheme}://{parsed.netloc}"
    try:
        resp = session.get(f"{base}/wp-json/wp/v2/", timeout=timeout)
        if resp.status_code == 200:
            data = resp.json()
            gen = data.get("generator", "")
            if gen:
                ver = _extract_semver(gen)
                if ver:
                    return ver
    except Exception:
        pass
    return None


def _enrich_versions(technologies: list, target: str, resp_headers: dict, session, timeout: int) -> None:
    headers_lower = {k.lower(): v for k, v in resp_headers.items()}

    for tech in technologies:
        name = tech["name"]

        if name == "WordPress" and not tech.get("version"):
            ver = _enrich_wordpress_version(target, session, timeout)
            if ver:
                tech["version"] = ver
                tech["evidence"].append(f"WP REST API generator: {ver}")

        if name == "PHP" and not tech.get("version"):
            xpb = headers_lower.get("x-powered-by", "")
            m = re.search(r"PHP/?([\d.]+)", xpb, re.IGNORECASE)
            if m:
                tech["version"] = m.group(1)

        if name == "Nginx" and not tech.get("version"):
            srv = headers_lower.get("server", "")
            m = re.search(r"nginx/?([\d.]+)", srv, re.IGNORECASE)
            if m:
                tech["version"] = m.group(1)

        if name == "Apache" and not tech.get("version"):
            srv = headers_lower.get("server", "")
            m = re.search(r"Apache/?([\d.]+)", srv, re.IGNORECASE)
            if m:
                tech["version"] = m.group(1)


def _merge_detections(raw: list) -> list:
    merged: dict = {}
    for entry in raw:
        name = entry["name"]
        if name not in merged:
            merged[name] = {
                "name": name,
                "version": entry.get("version"),
                "category": entry.get("category", "Unknown"),
                "confidence": entry.get("confidence", 0),
                "evidence": list(entry.get("evidence", [])),
            }
        else:
            existing = merged[name]
            existing["confidence"] = min(existing["confidence"] + entry.get("confidence", 0), 100)
            existing["evidence"].extend(entry.get("evidence", []))
            if not existing["version"] and entry.get("version"):
                existing["version"] = entry["version"]

    for entry in merged.values():
        seen: list = []
        for e in entry["evidence"]:
            if e not in seen:
                seen.append(e)
        entry["evidence"] = seen

    return sorted(merged.values(), key=lambda x: x["confidence"], reverse=True)


def _print_rich_table(technologies: list) -> None:
    try:
        from rich.console import Console
        from rich.table import Table
        from rich import box
    except ImportError:
        return

    console = Console()

    by_cat: dict[str, list] = {}
    for tech in technologies:
        cat = tech["category"]
        by_cat.setdefault(cat, []).append(tech)

    table = Table(
        title="Detected Technologies",
        box=box.ROUNDED,
        show_lines=False,
        highlight=True,
    )
    table.add_column("Category",    style="cyan",    no_wrap=True, min_width=18)
    table.add_column("Technology",  style="bold white", min_width=22)
    table.add_column("Version",     style="green",   min_width=10)
    table.add_column("Confidence",  style="yellow",  min_width=12, justify="right")

    for cat in sorted(by_cat.keys()):
        for i, tech in enumerate(sorted(by_cat[cat], key=lambda t: t["confidence"], reverse=True)):
            ver_str = tech["version"] or "—"
            conf_str = f"{tech['confidence']}%"
            cat_display = cat if i == 0 else ""
            table.add_row(cat_display, tech["name"], ver_str, conf_str)

    console.print()
    console.print(table)


def _print_stack_summary(technologies: list) -> None:
    try:
        from rich.console import Console
        console = Console()
    except ImportError:
        console = None

    names_by_cat: dict[str, list[str]] = {}
    for tech in technologies:
        names_by_cat.setdefault(tech["category"], []).append(tech["name"])

    lang_cats   = {"Programming Language", "Framework"}
    server_cats = {"Web Server"}
    cdn_cats    = {"CDN", "Cloud Platform"}

    langs   = []
    servers = []
    cdns    = []
    for tech in technologies:
        cat = tech["category"]
        ver = f" {tech['version']}" if tech.get("version") else ""
        label = f"{tech['name']}{ver}"
        if cat in lang_cats and label not in langs:
            langs.append(label)
        elif cat in server_cats and label not in servers:
            servers.append(label)
        elif cat in cdn_cats and label not in cdns:
            cdns.append(label)

    parts = []
    if langs:
        parts.append("Stack: " + " + ".join(langs))
    if servers:
        parts.append("Server: " + " / ".join(servers))
    if cdns:
        parts.append("CDN: " + " / ".join(cdns))

    summary_line = " | ".join(parts) if parts else "Stack: (unknown)"

    if console:
        console.print(f"\n[bold cyan]Summary:[/bold cyan] {summary_line}\n")
    else:
        print(f"\nSummary: {summary_line}\n")

    non_cdn = [t for t in technologies if t["category"] not in cdn_cats]
    if cdns and not non_cdn:
        msg = (
            "Limited detection — target may be fully proxied by CDN. "
            "Try running after disabling proxy or on a direct IP."
        )
        if console:
            console.print(f"[bold yellow]WARNING:[/bold yellow] {msg}\n")
        else:
            print(f"WARNING: {msg}\n")


def run_tech_detect(config: dict, reports_dir: str, timestamp: str) -> None:
    from utils.output import (
        print_status, print_found, print_warning, print_error,
        print_section_header, print_success,
    )
    from utils.validators import extract_domain
    from utils.report import save_report
    from utils.http_client import build_session

    target  = config["target"]
    domain  = extract_domain(target)
    timeout = config.get("timeout", 10)

    print_section_header(f"Technology Fingerprinting — {domain}")

    session = build_session(config)
    session.verify = False

    try:
        resp         = session.get(target, timeout=session._timeout)
        html_body    = resp.text
        resp_headers = dict(resp.headers)
        resp_cookies = {c.name: c.value for c in resp.cookies}
        resp_url     = resp.url
    except Exception as exc:
        print_error("TECH", f"Failed to fetch target: {exc}")
        save_report("tech_detect", target, {"error": str(exc)}, reports_dir, timestamp)
        return False

    try:
        soup = BeautifulSoup(html_body, "lxml")
    except Exception:
        soup = BeautifulSoup("", "lxml")

    tech_db = _load_tech_db()
    if not tech_db:
        print_warning("TECH", "Technology database not loaded — check wordlists/technologies.json")

    raw_detections: list[dict] = []

    for tech_name, tech in tech_db.items():
        category    = tech.get("cats", ["Unknown"])[0]
        entry_conf  = 0
        entry_ev    = []
        entry_ver   = None

        c, ev, ver = _check_headers(tech_name, tech, resp_headers)
        entry_conf += c; entry_ev.extend(ev)
        if ver and not entry_ver:
            entry_ver = ver

        c, ev = _check_cookies(tech_name, tech, resp_cookies)
        entry_conf += c; entry_ev.extend(ev)

        c, ev, ver = _check_html(tech_name, tech, html_body)
        entry_conf += c; entry_ev.extend(ev)
        if ver and not entry_ver:
            entry_ver = ver

        c, ev, ver = _check_meta(tech_name, tech, soup)
        entry_conf += c; entry_ev.extend(ev)
        if ver and not entry_ver:
            entry_ver = ver

        c, ev, ver = _check_scripts(tech_name, tech, soup)
        entry_conf += c; entry_ev.extend(ev)
        if ver and not entry_ver:
            entry_ver = ver

        c, ev = _check_url_ext(tech_name, tech, resp_url)
        entry_conf += c; entry_ev.extend(ev)

        if entry_conf > 0:
            raw_detections.append({
                "name":       tech_name,
                "version":    entry_ver,
                "category":   category,
                "confidence": min(entry_conf, 100),
                "evidence":   entry_ev,
            })

    print_status("TECH", "Vector 7: Computing favicon hash...")
    favicon_hash, favicon_match = _get_favicon_hash(target, session, session._timeout)
    if favicon_match:
        print_found("TECH", f"Favicon hash {favicon_hash} → {favicon_match}")
        raw_detections.append({
            "name":       favicon_match,
            "version":    None,
            "category":   "Web Application",
            "confidence": 80,
            "evidence":   [f"Favicon hash: {favicon_hash}"],
        })
    elif favicon_hash is not None:
        print_status("TECH", f"Favicon hash: {favicon_hash} (no match in database)")

    print_status("TECH", "Vector 8: Error page fingerprinting...")
    try:
        for tech_name, ev_str in _check_error_page(target, session, session._timeout):
            raw_detections.append({
                "name":       tech_name,
                "version":    None,
                "category":   "Web Server",
                "confidence": 50,
                "evidence":   [ev_str],
            })
            print_found("TECH", f"Error page fingerprint: {tech_name}")
    except Exception as exc:
        print_error("TECH", f"Error page fingerprinting failed: {exc}")

    print_status("TECH", "Vector 9: Link header and preload hint analysis...")
    raw_detections.extend(_check_link_hints(resp_headers, soup))

    print_status("TECH", "Vector 10: Header combination fingerprinting...")
    raw_detections.extend(_check_header_combos(resp_headers))

    print_status("TECH", "Vector 11: JavaScript global variable fingerprinting...")
    raw_detections.extend(_check_js_globals(html_body))

    print_status("TECH", "Vector 12: robots.txt and sitemap.xml fingerprinting...")
    raw_detections.extend(_check_robots_sitemap(target, session, session._timeout))

    detected_names = {d["name"] for d in raw_detections}
    implied: list[dict] = []
    for tech_name, tech in tech_db.items():
        if tech_name in detected_names:
            for implied_name in tech.get("implies", []):
                if implied_name not in detected_names and implied_name in tech_db:
                    implied_cat = tech_db[implied_name].get("cats", ["Unknown"])[0]
                    implied.append({
                        "name":       implied_name,
                        "version":    None,
                        "category":   implied_cat,
                        "confidence": 40,
                        "evidence":   [f"Implied by: {tech_name}"],
                    })
    raw_detections.extend(implied)

    technologies = _merge_detections(raw_detections)

    _enrich_versions(technologies, target, resp_headers, session, session._timeout)

    server_header = resp_headers.get("Server", resp_headers.get("server", ""))
    server_info = {"name": None, "version": None}
    if server_header:
        server_info["name"] = server_header.split("/")[0]
        parts = server_header.split("/")
        if len(parts) > 1:
            server_info["version"] = parts[1].split(" ")[0]

    by_category: dict[str, int] = {}
    for tech in technologies:
        cat = tech["category"]
        by_category[cat] = by_category.get(cat, 0) + 1

    if technologies:
        print_status("TECH", f"Detected {len(technologies)} technologies")
        for tech in technologies:
            ver_str = f" v{tech['version']}" if tech.get("version") else ""
            print_found(
                tech["category"][:12].upper(),
                f"{tech['name']}{ver_str} — Confidence: {tech['confidence']}%",
            )
        _print_rich_table(technologies)
        _print_stack_summary(technologies)
    else:
        print_status("TECH", "No technologies detected")

    results = {
        "target":       target,
        "technologies": technologies,
        "server":       server_info,
        "favicon_hash":  favicon_hash,
        "favicon_match": favicon_match,
        "summary": {
            "total_technologies": len(technologies),
            "by_category":        by_category,
        },
    }

    path = save_report("tech_detect", target, results, reports_dir, timestamp)
    print_success("REPORT", path)
