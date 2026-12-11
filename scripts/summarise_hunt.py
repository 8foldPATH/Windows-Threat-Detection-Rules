#!/usr/bin/env python3
"""Summarise a Chainsaw hunt (JSON) of all WTD rules as Markdown, with public IPs masked.

Raw Chainsaw output can't always be published: Security 4624 events from the analyst's own
Remote Desktop sessions contain their home IP address. This writes a summary that can be:
  - hits per rule, for every WTD rule (including rules with 0 hits);
  - one line per hit with the fields an analyst needs, every public IPv4 address replaced
    by "x.x.x.x (public, masked)".

Usage:
  python scripts/summarise_hunt.py <chainsaw-hunt.json> <summary.md> [--title "..."]

Private (10/8, 172.16/12, 192.168/16), loopback (127/8) and link-local (169.254/16)
addresses are kept, because they only exist inside the lab network.
"""

import argparse
import ipaddress
import json
import re
import sys
from collections import defaultdict
from pathlib import Path

import yaml

REPO = Path(__file__).resolve().parent.parent
IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")

# Fields worth showing per hit, in order; only those present in an event are printed.
FIELDS = [
    "TargetUserName", "LogonType", "AuthenticationPackageName", "IpAddress", "WorkstationName",
    "Image", "CommandLine", "ParentImage", "TargetImage", "GrantedAccess", "SourceImage",
    "TargetObject", "Details", "TargetFilename", "TaskName", "ServiceName", "ImagePath",
    "New Value", "MemberSid", "SubjectUserName",
]


def mask(value):
    """Replace every public IPv4 address in a string with a placeholder."""
    return IPV4.sub(lambda m: "x.x.x.x (public, masked)" if is_public(m.group(0)) else m.group(0), str(value))


def is_public(text):
    """True if text is a valid IPv4 address outside the private, loopback and link-local ranges."""
    try:
        ip = ipaddress.ip_address(text)
    except ValueError:
        return False
    return not (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_unspecified)


def rule_index():
    """Map each rule's id to its WTD number and title."""
    index = {}
    for path in sorted((REPO / "detections").glob("*/WTD-*/*.yml")):
        rule = yaml.safe_load(path.read_text(encoding="utf-8"))
        index[rule["id"]] = (path.parent.name.split("_")[0], rule["title"])
    return index


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("hunt_json", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--title", default="Chainsaw hunt summary")
    args = parser.parse_args()

    rules = rule_index()
    hits = json.loads(args.hunt_json.read_text(encoding="utf-8") or "[]")
    by_rule = defaultdict(list)
    for hit in hits:
        wtd, _ = rules.get(hit.get("id"), (f"unknown rule {hit.get('id')}", hit.get("name")))
        by_rule[wtd].append(hit)

    lines = [f"# {args.title}", "",
             f"Source: `{args.hunt_json.name}` (Chainsaw v2.13.1 JSON). Public IPv4 addresses are masked.",
             "", "## Hits per rule", "", "| Rule | Title | Hits |", "| --- | --- | --- |"]
    for wtd, title in sorted(rules.values()):
        lines.append(f"| {wtd} | {title} | {len(by_rule.get(wtd, []))} |")
    unknown = [w for w in by_rule if w.startswith("unknown")]
    for wtd in unknown:
        lines.append(f"| {wtd} | {by_rule[wtd][0].get('name')} | {len(by_rule[wtd])} |")
    lines += ["", f"**Total:** {len(hits)} hits.", ""]

    for wtd in sorted(by_rule):
        lines += [f"## {wtd}", ""]
        for hit in sorted(by_rule[wtd], key=lambda h: h.get("timestamp", "")):
            event = hit["document"]["data"]["Event"]
            system, data = event["System"], event.get("EventData") or {}
            shown = [f"{name}: `{mask(data[name])}`" for name in FIELDS if data.get(name) not in (None, "", "-")]
            lines.append(f"- {hit.get('timestamp', '')[:19]} UTC, {system.get('Channel')} "
                         f"{system.get('EventID')}, record {system.get('EventRecordID')}: " + "; ".join(shown))
        lines.append("")

    text = "\n".join(lines) + "\n"
    if any(is_public(m) for m in IPV4.findall(text)):
        print("Refusing to write: a public IP address survived masking.", file=sys.stderr)
        return 1
    args.output.write_text(text, encoding="utf-8")
    print(f"wrote {args.output}: {len(hits)} hits across {len(by_rule)} rules")
    return 0


if __name__ == "__main__":
    sys.exit(main())
