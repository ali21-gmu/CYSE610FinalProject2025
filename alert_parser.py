#!/usr/bin/env python3

#Module for parsing and validating Suricata EVE JSON alerts.


import json
from datetime import datetime
from typing import Iterator, Dict, Any, Optional

def parse_eve_file(filepath: str) -> Iterator[Dict[str, Any]]:
    #Get each valid Suricata event object from eve.json.
    with open(filepath, "r", encoding="utf-8") as f:
        for line in f:
            try:
                event = json.loads(line)
                if event.get("event_type") == "alert":
                    yield event
            except json.JSONDecodeError:
                continue

def normalize_timestamp(event: Dict[str, Any]) -> Optional[float]:
    #Convert Suricata timestamp string to epoch seconds.
    ts = event.get("timestamp")
    if not ts:
        return None
    for fmt in ("%Y-%m-%dT%H:%M:%S.%f%z", "%Y-%m-%dT%H:%M:%S%z"):
        try:
            return datetime.strptime(ts, fmt).timestamp()
        except ValueError:
            continue
    return None

def get_alert_summary(event: Dict[str, Any]) -> Dict[str, Any]:
    #Extract key alert information for further enrichment.
    return {
        "timestamp": event.get("timestamp"),
        "src_ip": event.get("src_ip"),
        "dest_ip": event.get("dest_ip"),
        "signature": event.get("alert", {}).get("signature", ""),
        "category": event.get("alert", {}).get("category", ""),
        "severity": event.get("alert", {}).get("severity", 1),
    }
