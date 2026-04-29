"""Input validation utilities for IronStrike."""

import re
import socket
from urllib.parse import urlparse


def normalize_target(target: str) -> str:
    target = target.strip()
    if not target.startswith(("http://", "https://")):
        target = f"http://{target}"
    return target


def extract_domain(target: str) -> str:
    target = normalize_target(target)
    parsed = urlparse(target)
    return parsed.hostname or target


def resolve_target_ip(target: str) -> str:
    domain = extract_domain(target)
    try:
        return socket.gethostbyname(domain)
    except socket.gaierror:
        return ""


def is_valid_ip(value: str) -> bool:
    try:
        socket.inet_pton(socket.AF_INET, value)
        return True
    except socket.error:
        try:
            socket.inet_pton(socket.AF_INET6, value)
            return True
        except socket.error:
            return False


def is_valid_domain(value: str) -> bool:
    pattern = r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$"
    return bool(re.match(pattern, value))


def is_valid_url(value: str) -> bool:
    try:
        result = urlparse(value)
        return all([result.scheme, result.netloc])
    except Exception:
        return False
