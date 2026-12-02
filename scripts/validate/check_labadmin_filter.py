"""Replay the rejected account-rule candidate on registered train inputs and fixtures."""
import csv
import json
import sqlite3
import subprocess
import sys
from collections import Counter
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory

from check_sqlite_fixtures import FIXTURES, OUTPUT, ROOT, RULES, digest, read_json, save_json


def convert(rule, expected_hash):
    if digest(rule) != expected_hash.upper():
        raise ValueError(f"Unexpected rule bytes: {rule.name}")
    with TemporaryDirectory() as directory:
        out = Path(directory) / "query.sql"
        subprocess.run([Path(sys.executable).with_name("sigma.exe"), "convert", "-t", "sqlite",
                        "-p", "windows-logsources", "-o", out, rule], check=True)
        sql = out.read_text(encoding="utf-8-sig").strip().rstrip(";")
    return {"file": rule.relative_to(ROOT).as_posix(), "sha256": expected_hash.upper(), "sql": sql}


def matches(db, rule, events):
    db.execute("DELETE FROM logs")
    db.executemany("INSERT INTO logs VALUES (?,?,?,?)", events)
    return sorted(row[0] for row in db.execute(f"SELECT EventRecordID FROM ({rule['sql']})"))


def split_hits(ids, target_ids, reference_id):
    if reference_id in target_ids:
        raise ValueError("A historical reference is also marked as the action under evaluation.")
    return {
        "target": [i for i in ids if i in target_ids],
        "other": [i for i in ids if i not in target_ids and i != reference_id],
        "reference": [i for i in ids if i == reference_id],
    }


def main():
    original = RULES / "win_security_user_creation.yml"
    candidate = ROOT / "rules/windows/adapted/win_security_user_creation_exclude_labadmin.yml"
    rules = {"upstream": convert(original, read_json(original.with_suffix(".metadata.json"))["sha256"]),
             "candidate": convert(candidate, candidate.with_suffix(".sha256").read_text().strip())}
    native = read_json(ROOT / "reports/sqlite-train.json")
    normalized = OUTPUT / "train-events.jsonl"
    if digest(normalized) != native["jsonl_sha256"]:
        raise ValueError("Refresh the native train comparison before replay.")
    checks = {row["run_id"]: row for row in native["results"] if row["rule"] == "ACCOUNT-01"}
    with (ROOT / "data/labels/runs.csv").open(encoding="utf-8-sig", newline="") as ledger:
        train = {r["run_id"]: r for r in csv.DictReader(ledger)
                 if r["dataset"] == "train" and r["execution_status"] == "success"}
    if checks.keys() != train.keys():
        raise ValueError("Registered train IDs and native replay differ. Refresh sqlite-train.json.")
    plan = read_json(ROOT / "data/labels/run-plan-v1.json")
    supplementary = {r["run_id"] for r in plan["supplementary_runs"] if r["dataset"] == "train"}
    events = {rid: [] for rid in train}
    hashes = {}
    with normalized.open(encoding="utf-8") as stream:
        for line in stream:
            e = json.loads(line)
            rid = e["run_id"]
            if e["export_file"] == checks[rid]["export_file"]:
                if hashes.setdefault(rid, e["export_sha256"]) != e["export_sha256"]:
                    raise ValueError(f"Inconsistent export hashes: {rid}")
                events[rid].append((e["EventRecordID"], e["Channel"], e["EventID"], e["EventData"].get("SubjectUserName")))
    report = {"rules": rules, "normalized_sha256": native["jsonl_sha256"], "runs": []}
    totals = Counter()
    with closing(sqlite3.connect(":memory:")) as db:
        db.execute("CREATE TABLE logs (EventRecordID INTEGER PRIMARY KEY, Channel TEXT, EventID INTEGER, SubjectUserName TEXT)")
        for rid in sorted(train):
            row, oracle = train[rid], checks[rid]
            folder = ROOT / "data/raw" / rid
            if digest(folder / "export" / oracle["export_file"]) != hashes[rid]:
                raise ValueError(f"EVTX differs from normalized input: {rid}")
            comparison = read_json(folder / "analysis/comparison.json")
            measured = next(r for r in comparison["results"] if r["Rule"] == "ACCOUNT-01")
            if measured["RuleSHA256"].upper() != rules["upstream"]["sha256"] or measured["ProcessedEvents"] != len(events[rid]):
                raise ValueError(f"Rule or event count differs from Zircolite: {rid}")
            target_ids = set()
            if row["scenario_id"] == "ACCOUNT-01":
                target_ids.update(read_json(folder / "export/source.json")["security_target_ids"])
            results = {}
            for name, rule in rules.items():
                ids = matches(db, rule, events[rid])
                if name == "upstream" and ids != oracle["zircolite_record_ids"]:
                    raise ValueError(f"Upstream result differs from Zircolite: {rid}")
                hits = split_hits(ids, target_ids, oracle["source_reference_id"])
                if name == "upstream" and any(len(v) != measured[k.title() + "Hits"] for k, v in hits.items()):
                    raise ValueError(f"Hit attribution differs from registered evidence: {rid}")
                results[name] = hits
                if rid not in supplementary:
                    for kind, values in hits.items():
                        totals[name, kind] += len(values)
                    totals[name, row["label"] + "_flagged"] += bool(hits["target"])
            report["runs"].append({"run_id": rid, "label": row["label"], "supplementary": rid in supplementary,
                                   "export_file": oracle["export_file"], "export_sha256": hashes[rid], **results})
        controls = FIXTURES / "account-01-controls"
        cases = read_json(controls / "events.json")
        fixture_rows = [(c["EventRecordID"], c["Channel"], c["EventID"], c.get("SubjectUserName")) for c in cases]
        expected = sorted(c["record"] for c in read_json(controls / "expected.json") if c["match"])
        fixture_hits = {name: matches(db, rule, fixture_rows) for name, rule in rules.items()}
        if any(observed != expected for observed in fixture_hits.values()):
            raise ValueError(f"Control results changed: {fixture_hits}")
    report["fixtures"] = {"events_sha256": digest(controls / "events.json"), "rows": len(cases), **fixture_hits}
    report["main_runs"] = len(train) - len(train.keys() & supplementary)
    report["supplementary_runs"] = len(train.keys() & supplementary)
    report["main_totals"] = {name: {key: totals[name, key] for key in ("attack_flagged", "benign_flagged", "target", "other", "reference")}
                             for name in rules}
    save_json(ROOT / "reports/labadmin-filter/train-replay.json", report)
    print(json.dumps(report["main_totals"]))


if __name__ == "__main__":
    main()
