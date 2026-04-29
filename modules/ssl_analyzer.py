import socket
import ssl
from datetime import datetime
from urllib.parse import urlparse

import urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


WEAK_CIPHER_KEYWORDS = ["RC4", "DES", "3DES", "NULL", "EXPORT", "MD5", "ANON"]

TLS_PROTOCOLS = [
    ("SSLv3",   "SSLv3",   "SSLv3"),
    ("TLS 1.0", "TLSv1",   "TLSv1"),
    ("TLS 1.1", "TLSv1_1", "TLSv1_1"),
    ("TLS 1.2", "TLSv1_2", "TLSv1_2"),
    ("TLS 1.3", "TLSv1_3", None),
]


def _test_protocol(host: str, port: int, min_attr: str, max_attr: str | None,
                   timeout: int) -> tuple[bool, str | None]:
    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        try:
            min_ver = getattr(ssl.TLSVersion, min_attr)
            ctx.minimum_version = min_ver
            if max_attr:
                max_ver = getattr(ssl.TLSVersion, max_attr)
                ctx.maximum_version = max_ver
        except AttributeError:
            return False, None

        with socket.create_connection((host, port), timeout=timeout) as raw:
            with ctx.wrap_socket(raw, server_hostname=host) as ssl_sock:
                cipher_info = ssl_sock.cipher()
                cipher_name = cipher_info[0] if cipher_info else None
                return True, cipher_name
    except ssl.SSLError:
        return False, None
    except (ConnectionRefusedError, OSError, socket.timeout, socket.error):
        return False, None
    except Exception:
        return False, None


def _get_certificate_info(host: str, port: int, timeout: int) -> dict:
    info = {
        "subject_cn": None,
        "sans": [],
        "issuer": None,
        "valid_from": None,
        "valid_until": None,
        "days_until_expiry": None,
        "expired": None,
        "self_signed": None,
        "key_size": None,
        "signature_algorithm": None,
    }

    parsed_cert = {}
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_OPTIONAL
        with socket.create_connection((host, port), timeout=timeout) as raw:
            with ctx.wrap_socket(raw, server_hostname=host) as ssl_sock:
                parsed_cert = ssl_sock.getpeercert() or {}
    except Exception:
        pass

    der_bytes = None
    try:
        ctx2 = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx2.check_hostname = False
        ctx2.verify_mode = ssl.CERT_NONE
        with socket.create_connection((host, port), timeout=timeout) as raw:
            with ctx2.wrap_socket(raw, server_hostname=host) as ssl_sock:
                der_bytes = ssl_sock.getpeercert(binary_form=True)
    except Exception:
        pass

    not_after_dt = None

    if parsed_cert:
        subject_dict = dict(x[0] for x in parsed_cert.get("subject", []))
        issuer_dict = dict(x[0] for x in parsed_cert.get("issuer", []))

        info["subject_cn"] = subject_dict.get("commonName", "")
        info["issuer"] = issuer_dict.get("organizationName",
                                          issuer_dict.get("commonName", ""))
        info["sans"] = [v for t, v in parsed_cert.get("subjectAltName", []) if t == "DNS"]
        info["self_signed"] = (subject_dict == issuer_dict)

        for date_field, key in [("notBefore", "valid_from"), ("notAfter", "valid_until")]:
            raw_date = parsed_cert.get(date_field, "")
            if raw_date:
                try:
                    dt = datetime.strptime(raw_date, "%b %d %H:%M:%S %Y %Z")
                    info[key] = dt.isoformat() + "Z"
                    if key == "valid_until":
                        not_after_dt = dt
                        info["days_until_expiry"] = (dt - datetime.now()).days
                        info["expired"] = dt < datetime.now()
                except Exception:
                    pass

    pem = None
    if der_bytes:
        try:
            pem = ssl.DER_cert_to_PEM_cert(der_bytes)
        except Exception:
            pass
    if pem is None:
        try:
            pem = ssl.get_server_certificate((host, port), timeout=timeout)
        except Exception:
            pass

    if pem:
        try:
            from cryptography import x509 as cx509
            from cryptography.hazmat.primitives.asymmetric import rsa, ec

            cert_obj = cx509.load_pem_x509_certificate(pem.encode())

            try:
                pub_key = cert_obj.public_key()
                if hasattr(pub_key, "key_size"):
                    info["key_size"] = pub_key.key_size
            except Exception:
                pass

            try:
                if cert_obj.signature_hash_algorithm:
                    info["signature_algorithm"] = cert_obj.signature_hash_algorithm.name
            except Exception:
                pass

            if not parsed_cert:
                try:
                    from cryptography.x509 import NameOID
                    cn_attrs = cert_obj.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
                    info["subject_cn"] = cn_attrs[0].value if cn_attrs else ""
                except Exception:
                    pass

                try:
                    from cryptography.x509 import NameOID
                    org = cert_obj.issuer.get_attributes_for_oid(NameOID.ORGANIZATION_NAME)
                    cn2 = cert_obj.issuer.get_attributes_for_oid(NameOID.COMMON_NAME)
                    info["issuer"] = org[0].value if org else (cn2[0].value if cn2 else "")
                except Exception:
                    pass

                try:
                    san_ext = cert_obj.extensions.get_extension_for_class(
                        cx509.SubjectAlternativeName
                    )
                    info["sans"] = [
                        n.value for n in san_ext.value.get_values_for_type(cx509.DNSName)
                    ]
                except Exception:
                    pass

                try:
                    nb = getattr(cert_obj, "not_valid_before_utc",
                                 cert_obj.not_valid_before)
                    na = getattr(cert_obj, "not_valid_after_utc",
                                 cert_obj.not_valid_after)
                    nb_naive = nb.replace(tzinfo=None) if nb.tzinfo else nb
                    na_naive = na.replace(tzinfo=None) if na.tzinfo else na
                    info["valid_from"] = nb_naive.isoformat() + "Z"
                    info["valid_until"] = na_naive.isoformat() + "Z"
                    info["days_until_expiry"] = (na_naive - datetime.now()).days
                    info["expired"] = na_naive < datetime.now()
                    not_after_dt = na_naive
                except Exception:
                    pass

                try:
                    info["self_signed"] = (cert_obj.subject == cert_obj.issuer)
                except Exception:
                    pass

        except ImportError:
            pass
        except Exception:
            pass

    return info


def _check_hsts(session, target: str, timeout: int) -> dict:
    result = {
        "enabled": False,
        "max_age": None,
        "include_subdomains": False,
        "preload": False,
    }
    try:
        resp = session.get(target, timeout=timeout)
        hsts_val = resp.headers.get("Strict-Transport-Security", "")
        if not hsts_val:
            return result

        result["enabled"] = True
        for part in hsts_val.lower().split(";"):
            part = part.strip()
            if part.startswith("max-age="):
                try:
                    result["max_age"] = int(part.split("=", 1)[1].strip())
                except ValueError:
                    pass
            elif part == "includesubdomains":
                result["include_subdomains"] = True
            elif part == "preload":
                result["preload"] = True
    except Exception:
        pass
    return result


def _assign_grade(protocols: dict, weak_ciphers: list, cert: dict,
                  hsts: dict) -> str:
    expired = cert.get("expired", False)
    self_signed = cert.get("self_signed", False)
    has_cert = cert.get("subject_cn") is not None

    if expired or self_signed or not has_cert:
        return "F"
    if not protocols.get("TLS 1.2") and not protocols.get("TLS 1.3"):
        return "F"

    if protocols.get("SSLv3") or weak_ciphers:
        return "D"

    if protocols.get("TLS 1.0") or protocols.get("TLS 1.1"):
        return "C"

    if not hsts.get("enabled"):
        return "B"

    max_age = hsts.get("max_age") or 0
    if max_age >= 31536000:
        return "A+"

    return "A"


def run_ssl_analyzer(config: dict, reports_dir: str, timestamp: str) -> None:
    from utils.output import (
        print_status, print_found, print_warning, print_error,
        print_section_header, print_success,
    )
    from utils.validators import extract_domain
    from utils.report import save_report
    from utils.http_client import build_session

    target = config["target"]
    timeout = config.get("timeout", 10)

    parsed = urlparse(target)
    scheme = parsed.scheme.lower()
    host = parsed.hostname or extract_domain(target)
    port = parsed.port or (443 if scheme == "https" else 80)

    print_section_header(f"SSL/TLS Analyzer — {host}")

    if scheme != "https":
        print_warning("SSL", f"Target uses {scheme.upper()} — SSL/TLS analysis not applicable")
        session = build_session(config)
        reachable = False
        try:
            with socket.create_connection((host, 443), timeout=timeout):
                reachable = True
        except Exception:
            pass

        if not reachable:
            save_report(
                "ssl_analyzer", target,
                {"error": "Target does not use HTTPS"},
                reports_dir, timestamp,
            )
            print_warning("SSL", "Port 443 not reachable — saved error report")
            return

        target = f"https://{host}"
        port = 443
        print_status("SSL", f"Port 443 is open — analyzing HTTPS on {target}")

    print_status("SSL", "Testing protocol support...")
    protocols: dict[str, bool] = {}
    negotiated_ciphers: list[str] = []

    for proto_name, min_attr, max_attr in TLS_PROTOCOLS:
        supported, cipher = _test_protocol(host, port, min_attr, max_attr, timeout)
        protocols[proto_name] = supported
        status = "SUPPORTED" if supported else "not supported"
        if supported:
            negotiated_ciphers.append(cipher or "unknown")
            print_found("SSL", f"{proto_name:<10} {status}  cipher={cipher or 'unknown'}")
        else:
            print_status("SSL", f"{proto_name:<10} {status}")

    main_cipher = negotiated_ciphers[-1] if negotiated_ciphers else None

    weak_ciphers = []
    for cipher in negotiated_ciphers:
        for kw in WEAK_CIPHER_KEYWORDS:
            if kw in cipher.upper():
                weak_ciphers.append(cipher)
                print_warning("SSL", f"Weak cipher: {cipher}")
                break

    print_status("SSL", "Analyzing certificate...")
    cert_info = {}
    try:
        cert_info = _get_certificate_info(host, port, timeout)
        print_found("SSL", f"Subject CN: {cert_info.get('subject_cn', 'N/A')}")
        print_status("SSL", f"Issuer:     {cert_info.get('issuer', 'N/A')}")
        print_status("SSL", f"Valid from: {cert_info.get('valid_from', 'N/A')}")
        print_status("SSL", f"Valid until: {cert_info.get('valid_until', 'N/A')}")
        days = cert_info.get("days_until_expiry")
        if days is not None:
            if days < 0:
                print_warning("SSL", f"Certificate EXPIRED ({abs(days)} days ago)")
            elif days < 30:
                print_warning("SSL", f"Certificate expires in {days} days — renew soon!")
            else:
                print_status("SSL", f"Days until expiry: {days}")
        if cert_info.get("self_signed"):
            print_warning("SSL", "Certificate is SELF-SIGNED")
        key_size = cert_info.get("key_size")
        if key_size:
            status = "good" if key_size >= 2048 else "WEAK"
            print_status("SSL", f"Key size: {key_size} bits ({status})")
        sans = cert_info.get("sans", [])
        if sans:
            print_status("SSL", f"SANs: {', '.join(sans[:5])}" + (" ..." if len(sans) > 5 else ""))
    except Exception as exc:
        print_error("SSL", f"Certificate analysis failed: {exc}")

    print_status("SSL", "Checking HSTS...")
    hsts_info = {}
    try:
        session = build_session(config)
        session.verify = False
        https_target = f"https://{host}" if not target.startswith("https://") else target
        hsts_info = _check_hsts(session, https_target, session._timeout)
        if hsts_info.get("enabled"):
            print_found("SSL", f"HSTS enabled — max-age={hsts_info.get('max_age')}"
                         f"  includeSubDomains={hsts_info.get('include_subdomains')}"
                         f"  preload={hsts_info.get('preload')}")
        else:
            print_warning("SSL", "HSTS header not present")
    except Exception as exc:
        print_error("SSL", f"HSTS check failed: {exc}")

    ocsp_stapling = False

    grade = _assign_grade(protocols, weak_ciphers, cert_info, hsts_info)
    grade_color = {
        "A+": "A+  (Excellent)",
        "A":  "A   (Good)",
        "B":  "B   (Adequate)",
        "C":  "C   (Weak — deprecated protocols)",
        "D":  "D   (Poor — SSLv3 or weak ciphers)",
        "F":  "F   (Critical — invalid/expired/no cert)",
    }
    print_found("SSL", f"Grade: {grade_color.get(grade, grade)}")

    results = {
        "target": host,
        "grade": grade,
        "protocols": protocols,
        "cipher_suite": main_cipher,
        "weak_ciphers": weak_ciphers,
        "certificate": cert_info,
        "hsts": hsts_info,
        "ocsp_stapling": ocsp_stapling,
        "vulnerabilities": [],
    }

    vulns = []
    if protocols.get("SSLv3"):
        vulns.append({"id": "POODLE", "severity": "HIGH",
                      "description": "SSLv3 enabled — vulnerable to POODLE attack"})
    if protocols.get("TLS 1.0"):
        vulns.append({"id": "BEAST/POODLE-TLS",  "severity": "MEDIUM",
                      "description": "TLS 1.0 enabled — deprecated protocol"})
    if weak_ciphers:
        vulns.append({"id": "WEAK-CIPHER", "severity": "HIGH",
                      "description": f"Weak cipher suites: {', '.join(weak_ciphers)}"})
    results["vulnerabilities"] = vulns

    path = save_report("ssl_analyzer", target, results, reports_dir, timestamp)
    print_success("REPORT", path)
