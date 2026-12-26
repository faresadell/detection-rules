"""Every Sigma rule must fire on events it is written for and stay quiet on normal ones."""

import json
import sqlite3
from pathlib import Path

import pytest
from sigma.backends.sqlite import sqliteBackend
from sigma.collection import SigmaCollection

ROOT = Path(__file__).resolve().parent.parent
EVENTS = json.loads((ROOT / "tests/events.json").read_text())
FIELDS = ["timestamp", "EventID", "Provider_Name", "Image", "ParentImage", "CommandLine", "IpAddress"]


def alerts(name, events):
    """Loads the events in a small database and returns what the rule finds there."""
    rule = SigmaCollection.from_yaml((ROOT / f"sigma/{name}.yml").read_text())
    db = sqlite3.connect(":memory:")
    db.execute(f"CREATE TABLE logs ({', '.join(FIELDS)})")
    db.executemany(f"INSERT INTO logs VALUES ({', '.join('?' * len(FIELDS))})", [[e.get(f) for f in FIELDS] for e in events])
    return [row for query in sqliteBackend().convert(rule) for row in db.execute(query)]


@pytest.mark.parametrize("name", EVENTS)
def test_fires(name):
    for event in EVENTS[name]["hit"]:
        assert alerts(name, [event]), event


@pytest.mark.parametrize("name", EVENTS)
def test_stays_quiet(name):
    for event in EVENTS[name]["miss"]:
        assert not alerts(name, [event]), event


def sign_ins(count, seconds, addresses=1):
    """Failed sign-ins, one every so many seconds."""
    return [{"timestamp": f"2026-12-01 10:{i * seconds // 60:02}:{i * seconds % 60:02}", "EventID": 4625, "IpAddress": f"203.0.113.{i % addresses}"} for i in range(count)]


def test_sign_in_burst():
    assert alerts("win_failed_sign_in_burst", sign_ins(25, 5))
    assert not alerts("win_failed_sign_in_burst", sign_ins(10, 5)), "too few"
    assert not alerts("win_failed_sign_in_burst", sign_ins(25, 60)), "too slow"
    assert not alerts("win_failed_sign_in_burst", sign_ins(25, 5, addresses=25)), "different addresses"


def test_every_rule_is_tested():
    assert {f.stem for f in (ROOT / "sigma").glob("*.yml")} == {*EVENTS, "win_failed_sign_in_burst"}


def test_ids_are_unique():
    ids = [str(r.id) for f in (ROOT / "sigma").glob("*.yml") for r in SigmaCollection.from_yaml(f.read_text()).rules]
    assert len(ids) == len(set(ids)) == 9
