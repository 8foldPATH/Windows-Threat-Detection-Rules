"""Check every detection against its saved test events.

For each folder in detections/<category>/WTD-NNN_<name>/:
  1. Convert the Sigma rule to SQL with pySigma (SQLite backend, Sysmon + Windows pipelines).
  2. Load each test event into an in-memory SQLite table called `logs`.
  3. Files in tests/true_positive/ must match; files in tests/true_negative/ must not.

Test events are flat JSON made by scripts/chainsaw_to_test_event.py.
"""

import json
import re
import sqlite3
from pathlib import Path

import pytest
from sigma.backends.sqlite import sqliteBackend
from sigma.collection import SigmaCollection
from sigma.pipelines.sysmon import sysmon_pipeline
from sigma.pipelines.windows import windows_logsource_pipeline

REPO = Path(__file__).resolve().parent.parent
DETECTIONS = sorted(p for p in (REPO / "detections").glob("*/WTD-*") if p.is_dir())


def rule_file(folder):
    rules = sorted(folder.glob("*.yml"))
    assert len(rules) == 1, f"{folder.name}: expected 1 rule file, found {len(rules)}"
    return rules[0]


def to_sql(folder):
    """Return the SQL queries pySigma generates for the folder's rule."""
    rules = SigmaCollection.from_yaml(rule_file(folder).read_text(encoding="utf-8"))
    # Sysmon pipeline: e.g. process_creation -> EventID 1.
    # Windows pipeline: adds the Channel, and e.g. ps_script -> PowerShell EventID 4104.
    pipeline = sysmon_pipeline() + windows_logsource_pipeline()
    return sqliteBackend(processing_pipeline=pipeline).convert(rules)


def matches(queries, event):
    """Load one event into a fresh `logs` table and report whether any query returns it."""
    # Some Windows logs use field names with spaces (Defender 5007: "New Value"), while Sigma
    # rules use the same names without them ("NewValue"). Normalise as a SIEM would on ingest.
    event = {name.replace(" ", ""): value for name, value in event.items()}
    db = sqlite3.connect(":memory:")
    # COLLATE NOCASE makes "=" ignore case, as Sigma does. (LIKE already ignores case.)
    columns = ", ".join(f'"{name}" COLLATE NOCASE' for name in event)
    db.execute(f"CREATE TABLE logs ({columns})")
    placeholders = ", ".join("?" for _ in event)
    db.execute(f"INSERT INTO logs VALUES ({placeholders})", list(event.values()))

    for query in queries:
        while True:
            try:
                if db.execute(query).fetchone() is not None:
                    return True
                break
            except sqlite3.OperationalError as error:
                # The rule uses a field this event doesn't have. In Sigma a missing
                # field simply doesn't match, so add it as an empty column and retry.
                missing = re.match(r"no such column: (\S+)", str(error))
                if not missing:
                    raise
                db.execute(f'ALTER TABLE logs ADD COLUMN "{missing.group(1)}" COLLATE NOCASE')
    return False


def event_cases():
    for folder in DETECTIONS:
        for kind in ("true_positive", "true_negative"):
            for event_file in sorted((folder / "tests" / kind).glob("*.json")):
                case_id = f"{folder.name.split('_')[0]}/{kind}/{event_file.stem}"
                yield pytest.param(folder, kind, event_file, id=case_id)


@pytest.mark.parametrize("folder", DETECTIONS, ids=lambda f: f.name.split("_")[0])
def test_detection_has_true_positives(folder):
    """A detection with no true-positive events would pass without proving anything."""
    events = list((folder / "tests" / "true_positive").glob("*.json"))
    assert events, f"{folder.name} has no tests/true_positive/*.json events"


@pytest.mark.parametrize("folder, kind, event_file", list(event_cases()))
def test_event(folder, kind, event_file):
    event = json.loads(event_file.read_text(encoding="utf-8"))
    matched = matches(to_sql(folder), event)
    if kind == "true_positive":
        assert matched, f"rule did NOT match true positive {event_file.name}"
    else:
        assert not matched, f"rule matched true negative {event_file.name}"
