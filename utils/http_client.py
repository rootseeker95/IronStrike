"""HTTP session builder with retry support."""

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry


def build_session(config: dict) -> requests.Session:
    session = requests.Session()

    retry = Retry(
        total=3,
        backoff_factor=0.3,
        status_forcelist=[500, 502, 503, 504],
        allowed_methods=["GET", "POST", "HEAD", "OPTIONS"],
    )
    adapter = HTTPAdapter(max_retries=retry, pool_connections=20, pool_maxsize=20)
    session.mount("http://", adapter)
    session.mount("https://", adapter)

    # requests.Session does not auto-apply timeouts — callers must pass timeout=session._timeout
    session._timeout = config.get("timeout", 5)

    return session
