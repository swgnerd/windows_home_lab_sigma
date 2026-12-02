"""Compare sigma-cli queries in SQLite with Zircolite on pre-test controls."""
import hashlib
import json
import sqlite3
import subprocess
import sys
from importlib.metadata import version
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
OUTPUT = ROOT / "data/normalized/secondary-backend"
FIXTURES = ROOT / "tests/fixtures"
RULES = ROOT / "rules/windows/upstream"
ZIRCOLITE = ROOT / "vendor/Zircolite-4.7.1-windows-x64/Zircolite.exe"
FILES = {
    "ACCOUNT-01": "win_security_user_creation",
    "PS-01": "proc_creation_win_powershell_base64_encoded_cmd",
    "TASK-01": "proc_creation_win_schtasks_creation",
}


def read_json(path):
    return json.loads(path.read_text(encoding="utf-8-sig"))


def save_json(path, value):
    path.write_text(json.dumps(value, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest().upper()


def main():
    OUTPUT.mkdir(parents=True, exist_ok=True)
    datasets = {}
    for rule, folder in [("ACCOUNT-01", "account-01-controls"), ("PS-01", "ps-01-boundary"), ("TASK-01", "task-01-controls")]:
        expected = read_json(FIXTURES / folder / "expected.json")
        datasets[rule] = (
            read_json(FIXTURES / folder / "events.json"),
            sorted(row["record"] for row in expected if row["match"]),
        )
    events = [row for rows, _ in datasets.values() for row in rows]
    columns = list(dict.fromkeys(key for row in events for key in row))
    input_path = OUTPUT / "controls.json"
    save_json(input_path, events)
    database_path = OUTPUT / "controls.sqlite"
    packages = ["sigma-cli", "pysigma", "pysigma-backend-sqlite", "pysigma-pipeline-sysmon", "pysigma-pipeline-windows"]
    result = {
        "python": sys.version.split()[0],
        "sqlite": sqlite3.sqlite_version,
        "versions": {package: version(package) for package in packages},
        "zircolite_sha256": digest(ZIRCOLITE),
        "input_sha256": digest(input_path),
        "fixture_rows": len(events),
        "rules": {},
    }
    cli = Path(sys.executable).with_name("sigma.exe")
    if result["zircolite_sha256"] != "9AEA8D4ABBAAF2698117116FF684E74889F274AFCE7086F87C05E89700973610":
        raise ValueError("Zircolite binary differs from the project baseline")
    db = sqlite3.connect(database_path)
    try:
        db.row_factory = sqlite3.Row
        with db:
            db.execute("DROP TABLE IF EXISTS logs")
            defs = [
                f'"{col}" INTEGER' if col in ("EventID", "EventRecordID") else f'"{col}" TEXT'
                for col in columns
            ]
            db.execute(f"CREATE TABLE logs ({', '.join(defs)})")
            db.executemany(
                f"INSERT INTO logs VALUES ({', '.join('?' for _ in columns)})",
                [[row.get(col) for col in columns] for row in events],
            )
        for rule, filename in FILES.items():
            yaml = RULES / f"{filename}.yml"
            metadata = read_json(RULES / f"{filename}.metadata.json")
            if digest(yaml) != metadata["sha256"].upper():
                raise ValueError(f"Unexpected YAML for {rule}")
            pipelines = ["-p", "windows-logsources"]
            if rule != "ACCOUNT-01":
                pipelines = ["-p", "sysmon", *pipelines]
            sql_path = OUTPUT / f"{rule}.sql"
            subprocess.run([cli, "convert", "-t", "sqlite", *pipelines, "-o", sql_path, yaml], check=True)
            sql = sql_path.read_text(encoding="utf-8-sig").strip()
            from_sqlite = sorted(row["EventRecordID"] for row in db.execute(sql))
            zircon_output = OUTPUT / f"{rule}-zircolite.json"
            perf_file = OUTPUT / f"{rule}-performance.json"
            subprocess.run(
                [ZIRCOLITE, "--events", input_path, "--json-array-input", "--ruleset", yaml,
                 *pipelines, "--no-event-filter", "--rule-prefilter", "off", "--strict", "-o",
                 zircon_output, "-l", OUTPUT / f"{rule}.log", "--performance-json", perf_file],
                check=True, cwd=OUTPUT, stdout=subprocess.DEVNULL,
            )
            detections = read_json(zircon_output)
            perf = read_json(perf_file)
            if (len(detections) != 1 or detections[0]["id"] != metadata["rule_id"]
                    or perf["status"] != "complete" or perf["events"] != len(events)
                    or any(file.get("rule_errors") or file.get("pruned_rules") for file in perf["files"])):
                raise ValueError(f"Unexpected execution statistics for {rule}")
            from_zircolite = sorted(int(row["EventRecordID"]) for row in detections[0]["matches"])
            expected = datasets[rule][1]
            if from_sqlite != expected or from_zircolite != expected:
                raise ValueError(f"{rule}: expected {expected}, SQLite {from_sqlite}, Zircolite {from_zircolite}")
            result["rules"][rule] = {
                "sha256": digest(yaml), "sql": sql,
                "expected": expected, "sqlite_matches": from_sqlite, "zircolite_matches": from_zircolite,
            }
    finally:
        db.close()
    save_json(OUTPUT / "verification.json", result)
    print(json.dumps({rule: data["sqlite_matches"] for rule, data in result["rules"].items()}))


if __name__ == "__main__":
    main()
