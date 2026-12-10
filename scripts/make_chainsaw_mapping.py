#!/usr/bin/env python3
"""Make a project copy of Chainsaw's Sigma mapping with fields it is missing.

Chainsaw only matches Sigma fields that are listed in its mapping file, and silently
returns 0 hits for the rest. The stock v2.13.1 file `sigma-event-logs-all.yml`:
  - has no entry for `TaskContent` (the task's XML definition in Security event 4698);
  - maps `NewValue` only to `Event.EventData.NewValue`, but Defender event 5007 calls the
    field `New Value` (with a space). A second `NewValue` entry pointing at `New Value` is
    added; Chainsaw then checks both, and the original entry still works for other logs.

This script reads the stock file from your Chainsaw install and writes a patched copy
next to it. The copy is NOT committed to this repo: Chainsaw is GPL-3.0 licensed and this
repo is MIT, so only this script is shared.

Usage:
  python scripts/make_chainsaw_mapping.py
  python scripts/make_chainsaw_mapping.py --source <stock.yml> --output <patched.yml>
"""

import argparse
import sys
from pathlib import Path

MAPPINGS = Path.home() / "tools" / "chainsaw" / "mappings"

# (Sigma field, the existing field it goes after, event field it maps to).
# Every entry is hidden from table output.
EXTRA_FIELDS = [
    ("TaskContent", "TaskName", "TaskContent"),  # Security 4698: needed by WTD-005
    ("NewValue", "NewValue", "New Value"),  # Defender 5007: needed by WTD-014
]


def add_field(lines, field, after, target):
    """Insert a field mapping after the `after` field's block. Return the new lines."""
    for i, line in enumerate(lines[:-1]):
        if line.strip() == f"- from: {field}" and lines[i + 1].strip() == f"to: Event.EventData.{target}":
            return lines  # already present
    start = next(
        (i for i, line in enumerate(lines) if line.strip() == f"- from: {after}"), None
    )
    if start is None:
        raise SystemExit(f"Could not find the '{after}' field in the mapping file.")
    indent = lines[start][: len(lines[start]) - len(lines[start].lstrip())]
    end = start + 1
    # The block continues while lines are indented deeper than "- from:".
    while end < len(lines) and lines[end].startswith(indent + "  "):
        end += 1
    block = [
        f"{indent}- from: {field}",
        f"{indent}  to: Event.EventData.{target}",
        f"{indent}  visible: false",
    ]
    return lines[:end] + block + lines[end:]


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--source", type=Path, default=MAPPINGS / "sigma-event-logs-all.yml")
    parser.add_argument("--output", type=Path, default=MAPPINGS / "sigma-event-logs-wtdl.yml")
    args = parser.parse_args()

    lines = args.source.read_text(encoding="utf-8").split("\n")
    for field, after, target in EXTRA_FIELDS:
        lines = add_field(lines, field, after, target)
    args.output.write_text("\n".join(lines), encoding="utf-8")
    print(f"wrote {args.output}")
    for field, _, target in EXTRA_FIELDS:
        print(f"  added field: {field} -> {target}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
