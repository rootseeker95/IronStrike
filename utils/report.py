"""Standardized JSON report writer for IronStrike."""

import json
import os
from datetime import datetime

from banner import IRONSTRIKE_VERSION


def save_report(module_name: str, target: str, data: dict, reports_dir: str, timestamp: str) -> str:
    domain = target.replace("http://", "").replace("https://", "").split("/")[0].split(":")[0].lower()

    report = {
        "scan_info": {
            "tool": "IronStrike",
            "version": IRONSTRIKE_VERSION,
            "module": module_name,
            "target": target,
            "timestamp": datetime.now().isoformat(),
        },
        "results": data,
    }

    os.makedirs(reports_dir, exist_ok=True)
    filename = f"{module_name}_{domain}_{timestamp}.json"
    filepath = os.path.join(reports_dir, filename)

    with open(filepath, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2, default=str)

    return filepath
