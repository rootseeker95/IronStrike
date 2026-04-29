"""Module 4: Directory Finder — brute-force with smart 404 filtering."""

import hashlib
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from colorama import Fore, Style

EXTENSIONS = ["", ".php", ".html", ".asp", ".aspx", ".jsp", ".txt", ".xml", ".json", ".bak", ".old", ".log"]

_SOFT_404 = object()


def establish_baseline(session, target_url: str, timeout: int) -> dict | None:
    baselines = []

    for _ in range(3):
        random_path = f"/{uuid.uuid4().hex}"
        try:
            resp = session.get(
                f"{target_url.rstrip('/')}{random_path}",
                timeout=timeout,
                allow_redirects=False,
            )
            body_hash = hashlib.md5(resp.text.encode("utf-8", errors="replace")).hexdigest()
            baselines.append({
                "status_code": resp.status_code,
                "content_length": len(resp.content),
                "body_hash": body_hash,
            })
        except Exception:
            continue

    if not baselines:
        return None

    return {
        "status_codes": set(b["status_code"] for b in baselines),
        "body_hashes": set(b["body_hash"] for b in baselines),
        "content_length_range": (
            min(b["content_length"] for b in baselines) - 50,
            max(b["content_length"] for b in baselines) + 50,
        ),
    }


def is_false_positive(resp, baseline: dict | None) -> bool:
    if baseline is None:
        return resp.status_code == 404

    body_hash = hashlib.md5(resp.text.encode("utf-8", errors="replace")).hexdigest()

    if body_hash in baseline["body_hashes"]:
        return True

    if resp.status_code in baseline["status_codes"]:
        cl = len(resp.content)
        low, high = baseline["content_length_range"]
        if low <= cl <= high:
            return True

    return False


def scan_path(session, target_url: str, path: str, timeout: int, baseline, rate_limiter) -> dict | None:
    rate_limiter.acquire()
    url = f"{target_url.rstrip('/')}/{path.lstrip('/')}"

    try:
        resp = session.get(url, timeout=timeout, allow_redirects=False)

        if resp.status_code == 404:
            return None

        if is_false_positive(resp, baseline):
            return _SOFT_404

        return {
            "path": f"/{path.lstrip('/')}",
            "url": url,
            "status_code": resp.status_code,
            "content_length": len(resp.content),
            "content_type": resp.headers.get("Content-Type", ""),
            "redirect": resp.headers.get("Location", None),
        }

    except Exception:
        return None


def run_dirbuster(config: dict, reports_dir: str, timestamp: str) -> None:
    from utils.output import (
        print_status, print_warning, print_error,
        print_section_header, print_success,
    )
    from utils.validators import extract_domain
    from utils.report import save_report
    from utils.http_client import build_session
    from utils.rate_limiter import RateLimiter

    target = config["target"]
    domain = extract_domain(target)
    target_url = target.rstrip("/")
    threads = config.get("threads", 20)
    timeout = config.get("timeout", 5)
    rate_limit = config.get("rate_limit", 10)

    print_section_header(f"Directory Finder — Target: {target_url}")

    wordlist_path = Path(__file__).parent.parent / "wordlists" / "dirs.txt"
    try:
        with open(wordlist_path, "r", encoding="utf-8") as f:
            base_paths = [line.strip() for line in f if line.strip()]
    except FileNotFoundError:
        print_error("DIRBUSTER", f"Wordlist not found: {wordlist_path}")
        save_report("dirbuster", target, {"error": "wordlist not found"}, reports_dir, timestamp)
        return False

    print_status("INFO", f"Loaded {len(base_paths)} base paths from wordlist")

    session = build_session(config)
    rate_limiter = RateLimiter(rate=rate_limit)

    print_status("BASELINE", "Detecting server soft-404 behavior...")
    baseline = establish_baseline(session, target_url, timeout)
    if baseline:
        status_codes = ", ".join(str(s) for s in baseline["status_codes"])
        print_status("BASELINE", f"Baseline: status={status_codes}")
    else:
        print_warning("BASELINE", "Could not establish baseline — using status 404 only")

    all_paths = []
    for base in base_paths:
        # Skip paths that already have extensions to avoid double-extension
        if "." in base.split("/")[-1]:
            all_paths.append(base)
        else:
            for ext in EXTENSIONS:
                all_paths.append(f"{base}{ext}")

    print_status("SCAN", f"Scanning {len(all_paths)} paths with {threads} threads...")

    found_paths = []
    soft_404_filtered = 0
    total_tested = 0
    lock = threading.Lock()
    start_time = time.time()

    by_status: dict = {}

    def test_one(path: str):
        nonlocal total_tested, soft_404_filtered
        result = scan_path(session, target_url, path, timeout, baseline, rate_limiter)

        with lock:
            total_tested += 1
            if result is _SOFT_404:
                soft_404_filtered += 1

        if result and result is not _SOFT_404:
            status = result["status_code"]
            if status == 200:
                print(
                    f"{Fore.GREEN}[FOUND]{Style.RESET_ALL}  "
                    f"{Fore.GREEN}{status}{Style.RESET_ALL}  "
                    f"{result['path']:<50}  "
                    f"{result['content_length']} bytes"
                )
            with lock:
                found_paths.append(result)
                by_status[str(status)] = by_status.get(str(status), 0) + 1

    with ThreadPoolExecutor(max_workers=threads) as pool:
        pool.map(test_one, all_paths)

    elapsed = time.time() - start_time
    print_status(
        "STATS",
        f"{len(found_paths)} found | {total_tested} tested | "
        f"Scan time: {elapsed:.1f}s",
    )

    results = {
        "target": target,
        "baseline": {
            "detected": baseline is not None,
            "soft_404_status": (
                list(baseline["status_codes"])[0]
                if baseline and baseline["status_codes"] else None
            ),
        },
        "found_paths": found_paths,
        "summary": {
            "total_found": len(found_paths),
            "total_tested": total_tested,
            "soft_404_filtered": soft_404_filtered,
            "by_status": by_status,
            "scan_duration_seconds": round(elapsed, 2),
        },
    }

    path_out = save_report("dirbuster", target, results, reports_dir, timestamp)
    print_success("REPORT", path_out)
