#!/usr/bin/env python3
"""Export article-relevant Cowrie events without honeypot destinations or credentials."""

import argparse
import json
from pathlib import Path


SAFE_DATA_FIELDS = {
    "arch",
    "destfile",
    "duplicate",
    "duration_ms",
    "hassh",
    "hasshAlgorithms",
    "input",
    "name",
    "protocol",
    "shasum",
    "value",
    "version",
}


def redact_event(event):
    data = event.get("data") or {}
    return {
        "session": event.get("session"),
        "occurred": event.get("occurred"),
        "src_ip": event.get("src_ip"),
        "event_type": event.get("event_type"),
        "data": {key: data[key] for key in sorted(SAFE_DATA_FIELDS & data.keys())},
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("source", type=Path)
    parser.add_argument("destination", type=Path)
    args = parser.parse_args()

    with args.source.open() as source, args.destination.open("w") as destination:
        for line in source:
            record = json.loads(line)
            output = {
                "session": record.get("session"),
                "events": [redact_event(event) for event in record.get("events", [])],
            }
            destination.write(json.dumps(output, separators=(",", ":")) + "\n")


if __name__ == "__main__":
    main()
