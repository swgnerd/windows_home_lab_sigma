"""Replay stored sigma-cli SQL on labelled native train exports and compare raw RecordIDs."""
import csv
import json
import os
import sqlite3
from pathlib import Path

from check_sqlite_fixtures import OUTPUT, ROOT, digest, read_json, save_json


def main():
    sql_bundle = read_json(OUTPUT / "verification.json")
    source = OUTPUT / "train-events.jsonl"
    with (ROOT / "data/labels/runs.csv").open(encoding="utf-8-sig", newline="") as ledger:
        runs = [row["run_id"] for row in csv.DictReader(ledger)
                if row["dataset"] == "train" and row["execution_status"] == "success"]
    columns = [
        "run_id", "export_file", "export_sha256", "EventRecordID", "Channel", "EventID",
        "Computer", "Provider_Name", "SystemTime", "ExecutionProcessID", "ExecutionThreadID", "Image", "ParentImage", "OriginalFileName",
        "CommandLine", "User", "ScriptBlockId", "MessageNumber", "MessageTotal", "ScriptBlockText", "EventData",
    ]
    partial = OUTPUT / "train-working.sqlite"
    db = sqlite3.connect(partial)
    checks = []
    try:
        with db:
            db.execute("DROP TABLE IF EXISTS logs")
            defs = [f'"{col}" ' + ("INTEGER" if col in ("EventRecordID", "EventID", "ExecutionProcessID", "ExecutionThreadID", "MessageNumber", "MessageTotal") else "TEXT")
                    for col in columns]
            db.execute(f"CREATE TABLE logs ({', '.join(defs)}, PRIMARY KEY (run_id,export_file,Channel,EventRecordID))")
            with source.open(encoding="utf-8") as infile:
                for line in infile:
                    event = json.loads(line)
                    fields = event["EventData"]
                    event["EventData"] = json.dumps(fields, ensure_ascii=False)
                    db.execute(f"INSERT INTO logs VALUES ({','.join('?' for _ in columns)})",
                               [event.get(key, fields.get(key)) for key in columns])
            db.execute("DROP VIEW IF EXISTS script_blocks")
            db.execute("""
                CREATE VIEW script_blocks AS
                SELECT run_id, export_file, Computer, ExecutionProcessID, ScriptBlockId,
                       MAX(MessageTotal) AS expected_parts, COUNT(*) AS recorded_parts,
                       CASE WHEN MIN(MessageNumber)=1 AND MAX(MessageNumber)=MAX(MessageTotal)
                            AND MIN(MessageTotal)=MAX(MessageTotal) AND COUNT(*)=MAX(MessageTotal)
                            AND COUNT(DISTINCT MessageNumber)=COUNT(*)
                            THEN GROUP_CONCAT(ScriptBlockText, '' ORDER BY MessageNumber) END AS complete_text
                FROM logs WHERE EventID=4104 AND ScriptBlockId IS NOT NULL
                GROUP BY run_id, export_file, Computer, ExecutionProcessID, ScriptBlockId
            """)
        for rid in runs:
            folder = ROOT / "data/raw" / rid
            analysis = folder / "analysis"
            comparison = read_json(analysis / "comparison.json")
            raw_results = analysis / comparison.get("artifact_directory", "")
            found = {row[0]: row[1] for row in db.execute(
                "SELECT DISTINCT export_file, export_sha256 FROM logs WHERE run_id=?", (rid,)
            )}
            source_path = folder / "export/source.json"
            source_manifest = read_json(source_path) if source_path.is_file() else comparison
            for filename, file_hash in found.items():
                if digest(folder / "export" / filename) != file_hash:
                    raise ValueError(f"Changed export {rid}/{filename}")
            for result in comparison["results"]:
                rule = result["Rule"]
                if result["RuleSHA256"].upper() != sql_bundle["rules"][rule]["sha256"]:
                    raise ValueError(f"SQL rule version differs: {rid}/{rule}")
                ref = source_manifest.get("reference_id", source_manifest.get("security_reference_record_id", source_manifest.get("reference_record_id")))
                filename = "sysmon.evtx"
                if rule == "ACCOUNT-01":
                    filename = "security-with-reference.evtx" if "security-with-reference.evtx" in found else "security.evtx"
                if filename not in found:
                    raise ValueError(f"Missing input {rid}/{filename}")
                query = sql_bundle["rules"][rule]["sql"].rstrip(";")
                actual = sorted(row[0] for row in db.execute(
                    f"SELECT EventRecordID FROM ({query}) WHERE run_id=? AND export_file=?", (rid, filename)
                ))
                raw = read_json(raw_results / f"{rule}.json")
                expected = sorted(int(row["EventRecordID"]) for detection in raw for row in detection["matches"])
                if (actual != expected or len(actual) != sum(result[key] for key in ("TargetHits", "OtherHits", "ReferenceHits"))):
                    raise ValueError(f"{rid} {rule}: SQLite {actual} / registered Zircolite {expected}")
                checks.append({"run_id": rid, "rule": rule, "export_file": filename,
                               "sqlite_record_ids": actual, "zircolite_record_ids": expected,
                               "reference_hits": result["ReferenceHits"], "source_reference_id": ref})
        count = db.execute("SELECT COUNT(*) FROM logs").fetchone()[0]
    finally:
        db.close()
    os.replace(partial, OUTPUT / "train.sqlite")
    save_json(ROOT / "reports/sqlite-train.json", {
        "registered_train_runs": len(runs), "checks": len(checks), "rows_including_reference_exports": count,
        "jsonl_sha256": digest(source), "query_bundle_sha256": digest(OUTPUT / "verification.json"), "results": checks,
    })
    print(f"{len(checks)} exact record-ID comparisons on {len(runs)} registered train runs; {count} normalized rows")


if __name__ == "__main__":
    main()
