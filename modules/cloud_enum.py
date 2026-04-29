"""Module 12: Cloud asset enumeration — discovers exposed S3, Azure Blob, and GCP buckets."""

from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.parse import urlparse

from colorama import Fore, Style

from utils.http_client import build_session
from utils.output import print_error, print_info, print_success, print_warning, print_header
from utils.report import save_report


def generate_bucket_names(base: str, full_domain: str = None) -> list:
    b = base.lower().strip()

    domain_prefix = []
    if full_domain:
        d = full_domain.lower().strip()
        if d != b:
            domain_prefix = [
                d,
                f"{d}-backup",
                f"{d}-assets",
                f"{d}-static",
                f"{d}-media",
                f"{d}-dev",
                f"{d}-staging",
                f"{d}-prod",
                f"{d}-logs",
            ]

    variations = domain_prefix + [
        b,
        f"{b}-backup",
        f"{b}-backups",
        f"{b}-bak",
        f"{b}-data",
        f"{b}-db",
        f"{b}-database",
        f"{b}-dev",
        f"{b}-development",
        f"{b}-staging",
        f"{b}-stage",
        f"{b}-prod",
        f"{b}-production",
        f"{b}-test",
        f"{b}-testing",
        f"{b}-static",
        f"{b}-assets",
        f"{b}-media",
        f"{b}-images",
        f"{b}-img",
        f"{b}-files",
        f"{b}-uploads",
        f"{b}-upload",
        f"{b}-logs",
        f"{b}-log",
        f"{b}-archive",
        f"{b}-archives",
        f"{b}-public",
        f"{b}-private",
        f"{b}-internal",
        f"{b}-api",
        f"{b}-cdn",
        f"{b}-web",
        f"{b}-www",
        f"{b}-app",
        f"{b}-apps",
        f"{b}-config",
        f"{b}-configs",
        f"{b}-secrets",
        f"{b}-keys",
        f"www-{b}",
        f"s3-{b}",
        f"{b}-s3",
        f"{b}-store",
        f"{b}-storage",
    ]
    seen = set()
    unique = []
    for v in variations:
        if v not in seen:
            seen.add(v)
            unique.append(v)
    return unique


def _check_bucket(session, bucket_name: str, timeout: int) -> list:
    found = []
    # AWS wildcard cert (*.s3.amazonaws.com) doesn't cover names with dots —
    # fall back to plain HTTP for those so the SSL handshake doesn't abort.
    s3_scheme = "http" if "." in bucket_name else "https"
    checks = [
        ("AWS S3",       f"{s3_scheme}://{bucket_name}.s3.amazonaws.com"),
        ("Azure Blob",   f"https://{bucket_name}.blob.core.windows.net"),
        ("GCP Storage",  f"https://storage.googleapis.com/{bucket_name}"),
    ]

    for provider, url in checks:
        try:
            resp = session.head(url, timeout=timeout, allow_redirects=False)
            code = resp.status_code

            if code == 200:
                found.append({
                    "bucket":      bucket_name,
                    "provider":    provider,
                    "url":         url,
                    "public":      True,
                    "severity":    "Critical",
                    "status_code": code,
                    "description": "Publicly accessible  -  directory listing enabled",
                })
            elif code == 403:
                found.append({
                    "bucket":      bucket_name,
                    "provider":    provider,
                    "url":         url,
                    "public":      False,
                    "severity":    "Low",
                    "status_code": code,
                    "description": "Bucket exists but access is restricted",
                })
        except Exception:
            pass

    return found


def run_cloud_enum(config: dict, reports_dir: str, timestamp: str) -> None:
    target = config.get("target", "")
    parsed = urlparse(target if "://" in target else f"http://{target}")
    host = parsed.hostname or target.split("/")[0]

    host_clean = host.lower()
    if host_clean.startswith("www."):
        host_clean = host_clean[4:]
    base_name = host_clean.split(".")[0]

    print_header("Cloud Asset Enumeration")
    print_info("CLOUD", f"Target: {target}")
    print_info("CLOUD", f"Base name: '{base_name}'")

    session = build_session(config)
    timeout = session._timeout
    threads = config.get("threads", 20)

    bucket_names = generate_bucket_names(base_name, host_clean)
    total_to_check = len(bucket_names) * 3  # 3 providers per name
    print_info("CLOUD", f"Generated {len(bucket_names)} bucket name variations")
    print_info("CLOUD", f"Checking {total_to_check} endpoints across AWS S3, Azure Blob, GCP Storage")
    print_info("CLOUD", f"Using {threads} concurrent threads\n")

    found_buckets: list = []
    checked = 0

    def _worker(bucket_name: str):
        return _check_bucket(session, bucket_name, timeout)

    with ThreadPoolExecutor(max_workers=threads) as executor:
        future_to_bucket = {
            executor.submit(_worker, name): name for name in bucket_names
        }
        for future in as_completed(future_to_bucket):
            bucket_name = future_to_bucket[future]
            checked += 1
            try:
                results = future.result()
                for r in results:
                    found_buckets.append(r)
                    sev_color = Fore.RED if r["public"] else Fore.YELLOW
                    pub_label = "PUBLIC" if r["public"] else "EXISTS (private)"
                    print(
                        f"  {sev_color}[FOUND]{Style.RESET_ALL} "
                        f"{r['provider']}: {r['url']}\n"
                        f"         Status: {pub_label} ({r['status_code']})  -  {r['description']}"
                    )
            except Exception:
                pass

    print()
    print_header("Cloud Enumeration Summary")
    public_count = sum(1 for b in found_buckets if b["public"])
    private_count = sum(1 for b in found_buckets if not b["public"])

    print_info("CLOUD", f"Bucket names tested : {len(bucket_names)}")
    print_info("CLOUD", f"Endpoints checked   : {total_to_check}")

    if not found_buckets:
        print_success("CLOUD", "No cloud assets found")
    else:
        print(
            f"{Fore.RED if public_count else Fore.YELLOW}[CLOUD]{Style.RESET_ALL} "
            f"Buckets found: {len(found_buckets)} total "
            f"({public_count} public/critical, {private_count} private/low)"
        )
        if public_count:
            print_warning("CLOUD", f"{public_count} PUBLICLY ACCESSIBLE buckets  -  immediate remediation required!")

    report_data = {
        "target":          target,
        "domain":          host,
        "base_name":       base_name,
        "bucket_names":    bucket_names,
        "found_buckets":   found_buckets,
        "summary": {
            "names_tested":     len(bucket_names),
            "endpoints_checked": total_to_check,
            "total_found":      len(found_buckets),
            "public_count":     public_count,
            "private_count":    private_count,
            "vulnerable":       public_count > 0,
        },
    }

    fpath = save_report("cloud_enum", target, report_data, reports_dir, timestamp)
    print_success("CLOUD", f"Report saved: {fpath}")
