"""Secure API key loader for IronStrike. Never hardcode keys in source files."""

import json
import os
from pathlib import Path


CONFIG_FILE = Path.home() / ".ironstrike" / "config.json"


def _load_config_file() -> dict:
    if CONFIG_FILE.exists():
        try:
            with open(CONFIG_FILE, "r") as f:
                return json.load(f)
        except Exception:
            return {}
    return {}


def get_nvd_api_key() -> str | None:
    key = os.environ.get("IRONSTRIKE_NVD_API_KEY")
    if key:
        return key.strip()

    config = _load_config_file()
    key = config.get("nvd_api_key")
    if key:
        return key.strip()

    return None


def save_nvd_api_key(key: str) -> bool:
    try:
        CONFIG_FILE.parent.mkdir(parents=True, exist_ok=True)
        config = _load_config_file()
        config["nvd_api_key"] = key.strip()
        with open(CONFIG_FILE, "w") as f:
            json.dump(config, f, indent=2)
        return True
    except Exception:
        return False
