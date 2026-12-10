#!/usr/bin/env python3
"""Turn Chainsaw JSON output into flat JSON test events.

Each output file holds one event: EventID, Channel, and every EventData
field at the top level. tests/test_rules.py loads these files into SQLite.

Works with both kinds of Chainsaw JSON:
  - `chainsaw hunt --json`   (each hit wraps the event in "document" -> "data")
  - `chainsaw search --json` (each item is the event itself)

Usage:
  python scripts/chainsaw_to_test_event.py <chainsaw.json> <output_dir> [--event-id N]
"""

import argparse
import json
import sys
from pathlib import Path


def text_value(value):
    """Windows XML can give {"#text": ..., "#attributes": ...}; keep only the text."""
    if isinstance(value, dict) and "#text" in value:
        return value["#text"]
    return value


def unwrap(item):
    """Return the {"Event": {...}} part of a hunt hit or a search result."""
    if "document" in item:
        return item["document"]["data"]
    return item


def flatten(item):
    event = unwrap(item)["Event"]
    system = event["System"]
    flat = {
        "EventID": int(text_value(system["EventID"])),
        "Channel": text_value(system["Channel"]),
    }
    for name, value in (event.get("EventData") or {}).items():
        flat[name] = text_value(value)
    record_id = text_value(system.get("EventRecordID", "unknown"))
    return flat, record_id


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("input", type=Path, help="Chainsaw JSON file")
    parser.add_argument("output_dir", type=Path, help="Folder for the test events")
    parser.add_argument("--event-id", type=int, help="Only keep events with this EventID")
    args = parser.parse_args()

    items = json.loads(args.input.read_text(encoding="utf-8"))
    args.output_dir.mkdir(parents=True, exist_ok=True)

    written = 0
    for item in items:
        flat, record_id = flatten(item)
        if args.event_id is not None and flat["EventID"] != args.event_id:
            continue
        # e.g. "Microsoft-Windows-Sysmon/Operational" -> "sysmon"; "...-Windows Defender/..." -> "windows-defender"
        source = flat["Channel"].split("/")[0].split("-")[-1].lower().replace(" ", "-")
        out = args.output_dir / f"{source}-{flat['EventID']}-record-{record_id}.json"
        out.write_text(json.dumps(flat, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        print(f"wrote {out}")
        written += 1

    if written == 0:
        print("No events written.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
