"""Module 11: HTTP method enumerator — effect-verified dangerous method detection."""

import time
import uuid
from urllib.parse import urlparse

import requests
import urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


HTTP_METHODS = [
    # Standard
    "GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS",
    # Extended / WebDAV
    "TRACE", "CONNECT", "PROPFIND", "PROPPATCH", "MKCOL", "COPY",
    "MOVE", "LOCK", "UNLOCK", "SEARCH",
    # Less common but dangerous
    "PURGE", "DEBUG", "TRACK", "ARBITRARY",
]

METHOD_RISK = {
    "GET":       "Info",
    "POST":      "Info",
    "HEAD":      "Info",
    "OPTIONS":   "Info",
    "PUT":       "High",
    "DELETE":    "Critical",
    "PATCH":     "Medium",
    "TRACE":     "Medium",
    "CONNECT":   "High",
    "DEBUG":     "Critical",
    "TRACK":     "Medium",
    "PURGE":     "Medium",
    "PROPFIND":  "Medium",
    "PROPPATCH": "High",
    "MKCOL":     "High",
    "COPY":      "High",
    "MOVE":      "High",
    "LOCK":      "Medium",
    "UNLOCK":    "Medium",
    "SEARCH":    "Medium",
    "ARBITRARY": "Info",
}

DANGEROUS_METHODS = {
    "PUT", "DELETE", "DEBUG", "TRACE", "CONNECT",
    "PROPPATCH", "MKCOL", "COPY", "MOVE",
}

# Non-dangerous methods that should be cross-referenced against Allow header.
# GET, HEAD, OPTIONS, POST are universal and skipped from this check.
ALLOW_HEADER_CHECKED_METHODS = {
    "PATCH", "SEARCH", "PURGE", "TRACK", "LOCK", "UNLOCK", "PROPFIND", "ARBITRARY",
}

WRITABLE_PATH_CANDIDATES = ["/dav/", "/webdav/", "/upload/", "/uploads/", "/files/"]

CONFIRMED   = "confirmed"
UNCONFIRMED = "unconfirmed"
DENIED      = "denied"
NOT_FOUND   = "not_found"
NO_RESPONSE = "no_response"
REDIRECT    = "redirect"
ERROR       = "error"


def _rq(method, url, timeout, ua, **kwargs):
    hdrs = kwargs.pop("headers", {})
    hdrs.setdefault("User-Agent", ua)
    return requests.request(
        method, url,
        verify=False,
        allow_redirects=False,
        timeout=timeout,
        headers=hdrs,
        **kwargs,
    )


def _classify_raw(status_code):
    if status_code is None:
        return NO_RESPONSE
    if 200 <= status_code < 300:
        return CONFIRMED
    if 300 <= status_code < 400:
        return REDIRECT
    if status_code in (401, 403, 405):
        return DENIED
    if status_code == 404:
        return NOT_FOUND
    if status_code >= 500:
        return ERROR
    return DENIED


def _has_webdav_error_body(text):
    lower = text.lower()
    return (
        "<?xml" in lower
        or "<d:error" in lower
        or "<dav:error" in lower
        or "multistatus" in lower
        and "status>http" in lower   # e.g. <D:status>HTTP/1.1 403 Forbidden</D:status>
    )


def _get_allow_methods(url, timeout, ua):
    try:
        resp = _rq("OPTIONS", url, timeout, ua)
        raw = resp.headers.get("Allow", resp.headers.get("allow", ""))
        methods = [m.strip() for m in raw.split(",") if m.strip()] if raw else []
        return resp, methods
    except Exception:
        return None, []


def _discover_test_path(target, timeout, ua):
    # Only a path explicitly advertising PUT/MKCOL in its Allow header is
    # considered write-capable — the DAV: header alone causes false positives.
    parsed = urlparse(target)
    base = f"{parsed.scheme}://{parsed.netloc}"
    for path in WRITABLE_PATH_CANDIDATES:
        url = base + path
        try:
            resp = _rq("OPTIONS", url, timeout, ua)
            allow = resp.headers.get("Allow", resp.headers.get("allow", ""))
            # Only trust explicit Allow header entries — not the DAV: header.
            if "PUT" in allow or "MKCOL" in allow:
                return url
        except Exception:
            continue
    return target


def _verify_put(test_url, timeout, ua):
    # Apache mod_dav returns 200 with a WebDAV XML error body on rejected PUTs.
    # 201 = strong signal; 200/204 = weak — require body match AND non-HTML Content-Type.
    uid = uuid.uuid4().hex[:12]
    file_url = test_url.rstrip("/") + f"/ironstrike_test_{uid}.txt"
    body = f"IronStrike-Test-{uid}"
    try:
        resp = _rq("PUT", file_url, timeout, ua,
                   data=body, headers={"Content-Type": "text/plain"})
        raw_status = resp.status_code

        # Reject if the server returned a WebDAV XML error body regardless of
        # the status code — mod_dav wraps 403/conflict errors in 200 responses.
        if _has_webdav_error_body(resp.text):
            return (
                DENIED, None,
                f"PUT returned {raw_status} but body contains WebDAV error XML",
                raw_status,
            )

        if raw_status not in (200, 201, 204):
            return DENIED, None, f"PUT returned {raw_status}", raw_status

        # Verify the file actually exists and has the correct content/type.
        get_resp = _rq("GET", file_url, timeout, ua)
        ct = get_resp.headers.get("Content-Type", "").lower()

        if raw_status == 201:
            # Strong signal path
            if get_resp.status_code == 200 and body in get_resp.text:
                if "html" not in ct and "xml" not in ct:
                    return CONFIRMED, file_url, "File uploaded and verified via GET (201)", raw_status
                return UNCONFIRMED, file_url, (
                    f"PUT 201 but GET Content-Type is '{ct}' — may be directory listing"
                ), raw_status
            return UNCONFIRMED, file_url, (
                f"PUT 201 but GET returned {get_resp.status_code} or body mismatch"
            ), raw_status

        else:
            # Weak signal path (200 or 204) — require strict verification
            if get_resp.status_code == 200 and body in get_resp.text:
                if "html" not in ct and "xml" not in ct:
                    return CONFIRMED, file_url, "File uploaded and verified via GET", raw_status
            return DENIED, None, (
                f"PUT {raw_status} but GET did not confirm file (likely false positive)"
            ), raw_status

    except Exception as exc:
        return NO_RESPONSE, None, str(exc)[:80], None


def _verify_delete(del_file_url, timeout, ua):
    try:
        resp = _rq("DELETE", del_file_url, timeout, ua)
        raw_status = resp.status_code
        if resp.status_code not in (200, 204):
            return DENIED, f"DELETE returned {resp.status_code}", raw_status
        get_resp = _rq("GET", del_file_url, timeout, ua)
        if get_resp.status_code == 404:
            return CONFIRMED, "DELETE verified — resource gone (GET 404)", raw_status
        return UNCONFIRMED, (
            f"DELETE {resp.status_code} but GET still returns {get_resp.status_code}"
        ), raw_status
    except Exception as exc:
        return NO_RESPONSE, str(exc)[:80], None


def _verify_mkcol(test_url, timeout, ua):
    uid = uuid.uuid4().hex[:12]
    dir_url = test_url.rstrip("/") + f"/ironstrike_dir_{uid}/"
    try:
        resp = _rq("MKCOL", dir_url, timeout, ua)
        raw_status = resp.status_code
        if _has_webdav_error_body(resp.text):
            return DENIED, None, f"MKCOL returned {raw_status} but body contains WebDAV error XML", raw_status
        if resp.status_code not in (200, 201):
            return DENIED, None, f"MKCOL returned {resp.status_code}", raw_status
        get_resp = _rq("GET", dir_url, timeout, ua)
        if get_resp.status_code in (200, 207, 301, 302):
            return CONFIRMED, dir_url, "Collection created and verified", raw_status
        return UNCONFIRMED, dir_url, (
            f"MKCOL {resp.status_code} but GET returned {get_resp.status_code}"
        ), raw_status
    except Exception as exc:
        return NO_RESPONSE, None, str(exc)[:80], None


def _verify_copy(test_url, file_url, timeout, ua):
    uid = uuid.uuid4().hex[:12]
    copy_url = test_url.rstrip("/") + f"/ironstrike_copy_{uid}.txt"
    try:
        resp = _rq("COPY", file_url, timeout, ua,
                   headers={"Destination": copy_url, "Overwrite": "T"})
        raw_status = resp.status_code
        if resp.status_code not in (200, 201, 204):
            return DENIED, None, f"COPY returned {resp.status_code}", raw_status
        get_resp = _rq("GET", copy_url, timeout, ua)
        if get_resp.status_code == 200:
            ct = get_resp.headers.get("Content-Type", "").lower()
            if "html" not in ct and "xml" not in ct:
                return CONFIRMED, copy_url, "COPY verified via GET on destination", raw_status
        return UNCONFIRMED, copy_url, (
            f"COPY {resp.status_code} but GET returned {get_resp.status_code} or wrong Content-Type"
        ), raw_status
    except Exception as exc:
        return NO_RESPONSE, None, str(exc)[:80], None


def _verify_move(test_url, file_url, timeout, ua):
    uid = uuid.uuid4().hex[:12]
    dest_url = test_url.rstrip("/") + f"/ironstrike_moved_{uid}.txt"
    try:
        resp = _rq("MOVE", file_url, timeout, ua,
                   headers={"Destination": dest_url, "Overwrite": "T"})
        raw_status = resp.status_code
        if resp.status_code not in (200, 201, 204):
            return DENIED, None, f"MOVE returned {resp.status_code}", raw_status
        get_resp = _rq("GET", dest_url, timeout, ua)
        if get_resp.status_code == 200:
            ct = get_resp.headers.get("Content-Type", "").lower()
            if "html" not in ct and "xml" not in ct:
                return CONFIRMED, dest_url, "MOVE verified via GET on destination", raw_status
        return UNCONFIRMED, dest_url, (
            f"MOVE {resp.status_code} but GET returned {get_resp.status_code} or wrong Content-Type"
        ), raw_status
    except Exception as exc:
        return NO_RESPONSE, None, str(exc)[:80], None


def _verify_proppatch(resource_url, timeout, ua):
    body = (
        '<?xml version="1.0" encoding="utf-8"?>'
        '<D:propertyupdate xmlns:D="DAV:">'
        '<D:set><D:prop>'
        '<D:displayname>IronStrike-Test</D:displayname>'
        '</D:prop></D:set>'
        '</D:propertyupdate>'
    )
    try:
        resp = _rq("PROPPATCH", resource_url, timeout, ua,
                   data=body, headers={"Content-Type": "application/xml"})
        raw_status = resp.status_code
        if resp.status_code not in (200, 207):
            return DENIED, f"PROPPATCH returned {resp.status_code}", raw_status
        body_lower = resp.text.lower()
        if "multistatus" in body_lower or "propstat" in body_lower:
            # Must be a success status inside the multistatus, not a 403 wrapped in XML
            if "403" not in body_lower and "forbidden" not in body_lower:
                return CONFIRMED, "PROPPATCH confirmed — valid XML multistatus response", raw_status
        return UNCONFIRMED, "PROPPATCH 200/207 but no valid multistatus body or embedded error", raw_status
    except Exception as exc:
        return NO_RESPONSE, str(exc)[:80], None


def _verify_trace(url, timeout, ua):
    uid = uuid.uuid4().hex[:12]
    probe_value = f"trace-{uid}"
    try:
        resp = _rq("TRACE", url, timeout, ua,
                   headers={"X-IronStrike-Trace": probe_value})
        raw_status = resp.status_code
        if resp.status_code != 200:
            return DENIED, f"TRACE returned {resp.status_code}", raw_status
        if probe_value in resp.text:
            return CONFIRMED, "XST confirmed — response echoes injected header value", raw_status
        return UNCONFIRMED, "TRACE returned 200 but did not echo injected header", raw_status
    except Exception as exc:
        return NO_RESPONSE, str(exc)[:80], None


def _verify_debug(url, timeout, ua):
    try:
        resp = _rq("DEBUG", url, timeout, ua,
                   headers={"Command": "stop-debug", "Accept": "application/xml, text/xml"})
        raw_status = resp.status_code
        if resp.status_code != 200:
            return DENIED, f"DEBUG returned {resp.status_code}", raw_status
        powered_by = resp.headers.get("X-Powered-By", "")
        server = resp.headers.get("Server", "")
        body_lower = resp.text.lower()
        if "ASP.NET" in powered_by or "iis" in server.lower() or "debugger" in body_lower:
            return CONFIRMED, "IIS DEBUG confirmed — ASP.NET/debug markers in response", raw_status
        return UNCONFIRMED, "DEBUG returned 200 but no ASP.NET/IIS debug markers found", raw_status
    except Exception as exc:
        return NO_RESPONSE, str(exc)[:80], None


def _verify_connect(url, timeout, ua):
    parsed = urlparse(url)
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    host_port = f"{parsed.hostname}:{port}"
    try:
        resp = _rq("CONNECT", url, timeout, ua, headers={"Host": host_port})
        raw_status = resp.status_code
        if resp.status_code == 200:
            body_lower = resp.text.lower()
            if "established" in body_lower or "tunnel" in body_lower:
                return CONFIRMED, "CONNECT tunnel established", raw_status
            return UNCONFIRMED, "CONNECT returned 200 but no tunnel establishment indicator", raw_status
        if resp.status_code == 407:
            return UNCONFIRMED, "CONNECT 407 Proxy Auth Required — proxy detected", raw_status
        return DENIED, f"CONNECT returned {resp.status_code}", raw_status
    except Exception as exc:
        return NO_RESPONSE, str(exc)[:80], None


def _cleanup_artifacts(urls, timeout, ua):
    results = []
    for url in urls:
        try:
            resp = _rq("DELETE", url, timeout, ua)
            results.append((url, resp.status_code in (200, 204, 404)))
        except Exception:
            results.append((url, False))
    return results


def run_http_methods(config: dict, reports_dir: str, timestamp: str) -> None:
    from utils.output import (
        print_status, print_found, print_warning, print_error,
        print_section_header, print_success,
    )
    from utils.validators import extract_domain
    from utils.report import save_report
    from utils.http_client import build_session
    from colorama import Fore, Style

    target = config["target"]
    domain = extract_domain(target)

    print_section_header(f"HTTP Method Enumerator — {domain}")

    session = build_session(config)
    session.verify = False

    timeout = getattr(session, "_timeout", None) or 10
    ua = session.headers.get("User-Agent", "IronStrike/1.0")

    print_status("METHODS", "Probing OPTIONS for Allow header...")
    _, allow_header_methods = _get_allow_methods(target, timeout, ua)
    if allow_header_methods:
        print_found("METHODS", f"Allow header: {', '.join(allow_header_methods)}")
    else:
        print_status("METHODS", "No Allow header returned by OPTIONS")

    test_path = config.get("test_path") or _discover_test_path(target, timeout, ua)
    if test_path != target:
        print_status("METHODS", f"Write tests will target: {test_path}")
        # Re-probe Allow header on the actual test path if it differs from target
        _, test_path_allow = _get_allow_methods(test_path, timeout, ua)
        if test_path_allow:
            print_found("METHODS", f"Test path Allow header: {', '.join(test_path_allow)}")
            # Merge: union of both allow headers for cross-referencing
            allow_header_methods = list(set(allow_header_methods) | set(test_path_allow))

    print_status("METHODS", f"Testing {len(HTTP_METHODS)} HTTP methods...")

    results_list        = []
    dangerous_confirmed = []
    unconfirmed_methods = []
    xst_vulnerable      = False
    iis_debug_enabled   = False

    summary = {
        "confirmed": 0,
        "unconfirmed": 0,
        "denied": 0,
        "not_found": 0,
        "errors": 0,
        "dangerous_confirmed_count": 0,
    }

    put_state    = None
    put_file_url = None

    cleanup_urls: list[str] = []

    try:
        for method in HTTP_METHODS:
            status_code      = None
            response_time_ms = 0
            notes            = ""
            state            = NO_RESPONSE
            is_dangerous     = method in DANGEROUS_METHODS

            t0 = time.time()
            try:
                if is_dangerous:
                    if method == "PUT":
                        state, put_file_url, notes, status_code = _verify_put(
                            test_path, timeout, ua
                        )
                        put_state = state
                        if put_file_url:
                            cleanup_urls.append(put_file_url)

                    elif method == "DELETE":
                        if put_state == CONFIRMED:
                            # Create a disposable file so we don't consume the
                            # primary test resource needed by PROPPATCH/COPY/MOVE.
                            del_uid  = uuid.uuid4().hex[:12]
                            del_url  = test_path.rstrip("/") + f"/ironstrike_del_{del_uid}.txt"
                            del_body = f"IronStrike-Delete-{del_uid}"
                            put2 = _rq("PUT", del_url, timeout, ua,
                                       data=del_body,
                                       headers={"Content-Type": "text/plain"})
                            if put2.status_code in (200, 201, 204) and not _has_webdav_error_body(put2.text):
                                cleanup_urls.append(del_url)
                                state, notes, status_code = _verify_delete(
                                    del_url, timeout, ua
                                )
                                if state == CONFIRMED:
                                    cleanup_urls = [u for u in cleanup_urls if u != del_url]
                            else:
                                state = UNCONFIRMED
                                notes = "Could not create a disposable file for DELETE verification"
                                status_code = put2.status_code
                        else:
                            # No PUT baseline — raw probe, never CONFIRMED
                            try:
                                resp = _rq("DELETE", target, timeout, ua)
                                status_code = resp.status_code
                                if resp.status_code in (200, 204):
                                    state = UNCONFIRMED
                                    notes = "DELETE returned 200/204 but not tested on a verified resource"
                                elif resp.status_code == 404:
                                    state = NOT_FOUND
                                    notes = "DELETE 404 — no resource at path"
                                else:
                                    state = DENIED
                                    notes = f"DELETE returned {resp.status_code}"
                            except Exception as exc:
                                state = NO_RESPONSE
                                notes = str(exc)[:80]

                    elif method == "MKCOL":
                        m_state, m_dir_url, notes, status_code = _verify_mkcol(
                            test_path, timeout, ua
                        )
                        state = m_state
                        if m_dir_url:
                            cleanup_urls.append(m_dir_url)

                    elif method == "COPY":
                        if put_state == CONFIRMED and put_file_url:
                            c_state, c_url, notes, status_code = _verify_copy(
                                test_path, put_file_url, timeout, ua
                            )
                            state = c_state
                            if c_url:
                                cleanup_urls.append(c_url)
                        else:
                            state = DENIED
                            notes = "COPY not testable — PUT prerequisite was not confirmed"

                    elif method == "MOVE":
                        if put_state == CONFIRMED and put_file_url:
                            mv_state, dest_url, notes, status_code = _verify_move(
                                test_path, put_file_url, timeout, ua
                            )
                            state = mv_state
                            if dest_url:
                                cleanup_urls.append(dest_url)
                            if mv_state == CONFIRMED:
                                cleanup_urls = [u for u in cleanup_urls if u != put_file_url]
                                put_file_url = dest_url
                            else:
                                put_file_url = None
                        else:
                            state = DENIED
                            notes = "MOVE not testable — PUT prerequisite was not confirmed"

                    elif method == "PROPPATCH":
                        if put_file_url:
                            state, notes, status_code = _verify_proppatch(
                                put_file_url, timeout, ua
                            )
                        else:
                            state = DENIED
                            notes = "PROPPATCH not testable — requires a PUT-confirmed resource"

                    elif method == "TRACE":
                        state, notes, status_code = _verify_trace(target, timeout, ua)
                        if state == CONFIRMED:
                            xst_vulnerable = True

                    elif method == "DEBUG":
                        state, notes, status_code = _verify_debug(target, timeout, ua)
                        if state == CONFIRMED:
                            iis_debug_enabled = True

                    elif method == "CONNECT":
                        state, notes, status_code = _verify_connect(target, timeout, ua)

                    else:
                        resp = _rq(method, target, timeout, ua)
                        status_code = resp.status_code
                        state = (
                            UNCONFIRMED
                            if 200 <= resp.status_code < 300
                            else _classify_raw(resp.status_code)
                        )

                else:
                    resp = _rq(method, target, timeout, ua)
                    status_code = resp.status_code

                    if method == "OPTIONS":
                        allow_raw = resp.headers.get("Allow", resp.headers.get("allow", ""))
                        if allow_raw and not allow_header_methods:
                            allow_header_methods = [
                                m.strip() for m in allow_raw.split(",") if m.strip()
                            ]
                        notes = f"Allow: {allow_raw}" if allow_raw else ""

                    state = _classify_raw(status_code)

                    # Permissive servers return 200 for any method; cross-reference
                    # the Allow header and downgrade if the method isn't listed.
                    if (
                        state == CONFIRMED
                        and method in ALLOW_HEADER_CHECKED_METHODS
                        and allow_header_methods  # only when we actually have an Allow header
                        and method not in allow_header_methods
                    ):
                        state = UNCONFIRMED
                        notes = (
                            notes + f" [not in Allow header — likely false positive]"
                        ).strip()

            except requests.exceptions.Timeout:
                state = NO_RESPONSE
                notes = "timeout"
            except requests.exceptions.ConnectionError:
                state = NO_RESPONSE
                notes = "connection error"
            except Exception as exc:
                state = NO_RESPONSE
                notes = str(exc)[:80]

            response_time_ms = int((time.time() - t0) * 1000)
            risk = METHOD_RISK.get(method, "Info")

            in_allow = method in allow_header_methods
            if is_dangerous:
                if state == UNCONFIRMED and not in_allow and allow_header_methods:
                    notes = (notes + " [not in Allow header — likely false positive]").strip()
                elif state == CONFIRMED and in_allow:
                    notes = (notes + " [HIGH CONFIDENCE — also in Allow header]").strip()

            if state == CONFIRMED and is_dangerous:
                dangerous_confirmed.append(method)
            if state == UNCONFIRMED and is_dangerous:
                unconfirmed_methods.append(method)

            risk_color = (
                Fore.RED    if risk in ("Critical", "High")
                else Fore.YELLOW if risk == "Medium"
                else Fore.CYAN
            )
            status_str = str(status_code) if status_code is not None else "---"
            time_str   = f"{response_time_ms}ms"

            if state == CONFIRMED and is_dangerous:
                label = f"{Fore.RED}[WARN] {Style.RESET_ALL}"
                suffix = f"{Fore.RED} ← DANGEROUS: {notes or method + ' confirmed'}{Style.RESET_ALL}"
                notes_part = ""
            elif state == UNCONFIRMED:
                label = f"{Fore.YELLOW}[?]    {Style.RESET_ALL}"
                suffix = ""
                notes_part = f"   → {notes}" if notes else "   → returned 200 but effect unverified"
            elif state == CONFIRMED:
                color = (
                    Fore.GREEN  if risk == "Info"
                    else Fore.YELLOW if risk == "Medium"
                    else Fore.RED
                )
                label = f"{color}[ALLOW]{Style.RESET_ALL}"
                suffix = ""
                notes_part = f"   → {notes}" if notes else ""
            else:
                label = f"{Fore.WHITE}[DENY] {Style.RESET_ALL}"
                suffix = ""
                notes_part = f"   → {notes}" if notes else ""

            print(
                f"{label}  {method:<12}{status_str:<6}{time_str:<8}"
                f"  {risk_color}[{risk}]{Style.RESET_ALL}{notes_part}{suffix}"
            )

            if state == CONFIRMED:
                summary["confirmed"] += 1
            elif state == UNCONFIRMED:
                summary["unconfirmed"] += 1
            elif state in (DENIED, NOT_FOUND):
                summary["denied"] += 1
            elif state in (ERROR, NO_RESPONSE):
                summary["errors"] += 1

            results_list.append({
                "method": method,
                "status_code": status_code,
                "response_time_ms": response_time_ms,
                "classification": state,
                "confirmed": state == CONFIRMED,
                "risk": risk,
                "notes": notes,
            })

        summary["dangerous_confirmed_count"] = len(dangerous_confirmed)

    finally:
        if cleanup_urls:
            print_status("METHODS", f"Cleaning up {len(cleanup_urls)} test artifact(s)...")
            for url, ok in _cleanup_artifacts(cleanup_urls, timeout, ua):
                if ok:
                    print_status("METHODS", f"Cleanup OK: {url}")
                else:
                    print_warning("METHODS", f"Cleanup FAILED: {url} — manual removal may be needed")

    if allow_header_methods:
        missed = [
            m for m in allow_header_methods
            if m in DANGEROUS_METHODS and m not in dangerous_confirmed
        ]
        if missed:
            print_warning(
                "METHODS",
                f"Allow header lists dangerous methods not confirmed by test: {', '.join(missed)}",
            )

    print(
        f"\n{Fore.CYAN}[SUMMARY]{Style.RESET_ALL} "
        f"Confirmed: {summary['confirmed']} | "
        f"Unconfirmed (possible FP): {summary['unconfirmed']} | "
        f"Denied: {summary['denied']} | "
        f"Dangerous confirmed: {summary['dangerous_confirmed_count']}"
    )

    for m in dangerous_confirmed:
        note = next(
            (r["notes"] for r in results_list if r["method"] == m and r["notes"]),
            f"{m} method confirmed",
        )
        print_warning("WARN", f"CRITICAL: {m} confirmed — {note}")

    if unconfirmed_methods:
        print_warning(
            "METHODS",
            f"Methods returned success codes but could not be effect-verified "
            f"(likely false positives): {', '.join(unconfirmed_methods)}",
        )

    if xst_vulnerable:
        print_warning("WARN", "TRACE — Cross-Site Tracing (XST) confirmed")

    if iis_debug_enabled:
        print_warning("WARN", "IIS DEBUG confirmed — potential remote debug / RCE vector")

    if allow_header_methods:
        print_warning("WARN", f"Allow header reveals: {', '.join(allow_header_methods)}")

    results = {
        "target": target,
        "methods_tested": len(HTTP_METHODS),
        "results": results_list,
        "allow_header_methods": allow_header_methods,
        "dangerous_allowed": dangerous_confirmed,
        "unconfirmed_methods": unconfirmed_methods,
        "xst_vulnerable": xst_vulnerable,
        "iis_debug_enabled": iis_debug_enabled,
        "summary": summary,
    }

    path = save_report("http_methods", target, results, reports_dir, timestamp)
    print_success("REPORT", path)
