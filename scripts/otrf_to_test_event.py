#!/usr/bin/env python3
"""Turn events from an OTRF Security-Datasets JSON file into flat JSON test events.

OTRF datasets (https://github.com/OTRF/Security-Datasets, MIT licence) are JSON Lines files:
one already-flat event per line, with collector fields (host names, message text, receive
times) mixed in. This keeps EventID, Channel and the event's own data fields, and drops the
collector fields, so the output matches scripts/chainsaw_to_test_event.py.

Usage:
  python -I scripts/otrf_to_test_event.py <dataset.json> <output_dir> --event-id 10 \\
      [--match FIELD=TEXT ...]

--match keeps only events whose FIELD contains TEXT (case-insensitive). Repeat it to require
several matches. Output files are named otrf-<source>-<EventID>-record-<RecordNumber>.json
(or ...-pid-<ProcessId>.json for datasets without RecordNumber).

Run it with "python -I" because the dataset is downloaded, untrusted data.
"""

import argparse
import json
import sys
from pathlib import Path

# Fields added by the log collector (NXLog/Logstash), not by Windows. Dropped from test events.
COLLECTOR_FIELDS = {
    "@timestamp", "@version", "AccountName", "AccountType", "Domain", "EventReceivedTime",
    "EventTime", "EventType", "ExecutionProcessID", "Hostname", "Keywords", "Message",
    "OpcodeValue", "ProviderGuid", "RecordNumber", "Severity", "SeverityValue",
    "SourceModuleName", "SourceModuleType", "SourceName", "Task", "ThreadID", "UserID",
    "Version", "host", "port", "Category", "Opcode", "EventIdx", "EventIdxTotal", "tags",
}


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("input", type=Path, help="OTRF dataset (.json, JSON Lines)")
    parser.add_argument("output_dir", type=Path)
    parser.add_argument("--event-id", type=int, required=True)
    parser.add_argument("--match", action="append", default=[], metavar="FIELD=TEXT")
    args = parser.parse_args()

    matches = [m.split("=", 1) for m in args.match]
    args.output_dir.mkdir(parents=True, exist_ok=True)
    written = 0
    with args.input.open(encoding="utf-8") as handle:
        for line in handle:
            if not line.strip():
                continue
            event = json.loads(line)
            if str(event.get("EventID")) != str(args.event_id):
                continue
            if not all(text.lower() in str(event.get(field, "")).lower() for field, text in matches):
                continue
            flat = {"EventID": int(event["EventID"]), "Channel": event.get("Channel", "")}
            for name, value in event.items():
                if name not in COLLECTOR_FIELDS and name not in flat:
                    flat[name] = value
            source = flat["Channel"].split("/")[0].split("-")[-1].lower()
            # Older OTRF datasets carry RecordNumber; newer ones don't, so fall back to the process ID.
            if event.get("RecordNumber") is not None:
                label = f"record-{event['RecordNumber']}"
            else:
                label = f"pid-{event.get('ProcessId', 'unknown')}"
            out = args.output_dir / f"otrf-{source}-{flat['EventID']}-{label}.json"
            out.write_text(json.dumps(flat, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
            print(f"wrote {out}")
            written += 1

    if written == 0:
        print("No events written.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
