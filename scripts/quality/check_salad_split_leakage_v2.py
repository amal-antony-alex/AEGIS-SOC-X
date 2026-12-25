#!/usr/bin/env python3
"""Memory-bounded, read-only SALAD-SOC three-way exact leakage audit.

Writes a JSON report and a temporary SQLite database. Does not alter CSV sources.
"""
import argparse
import csv
import hashlib
import json
import sqlite3
import tempfile
import time
from pathlib import Path

SPLITS = (("train", 1), ("val", 2), ("test", 4))
PAIRS = (("train", "val", 3), ("train", "test", 5), ("val", "test", 6))


def sha256(value):
    return hashlib.sha256(value.encode("utf-8")).digest()


def normalized_content_hash(row):
    content = {key: value for key, value in row.items() if key != "alert_id"}
    return sha256(json.dumps(content, sort_keys=True, ensure_ascii=False))


def insert_batch(conn, content_rows, id_rows):
    # One row per unique signature; OR split bits for cross-split membership.
    with conn:
        conn.executemany(
            "INSERT INTO content(hash, mask, occurrences) VALUES (?, ?, 1) "
            "ON CONFLICT(hash) DO UPDATE SET "
            "mask = (content.mask | excluded.mask), "
            "occurrences = content.occurrences + 1",
            content_rows,
        )
        conn.executemany(
            "INSERT INTO alert_ids(hash, mask, occurrences) VALUES (?, ?, 1) "
            "ON CONFLICT(hash) DO UPDATE SET "
            "mask = (alert_ids.mask | excluded.mask), "
            "occurrences = alert_ids.occurrences + 1",
            id_rows,
        )


def scan(conn, path, split, bit, batch_size, progress_every):
    stats = {"records": 0, "missing_alert_ids": 0}
    content_rows, id_rows = [], []
    started = time.monotonic()
    with path.open("r", encoding="utf-8-sig", errors="replace", newline="") as stream:
        reader = csv.DictReader(stream)
        if not reader.fieldnames or "alert_id" not in reader.fieldnames:
            raise ValueError(f"Expected CSV header with alert_id: {path}")
        for row in reader:
            stats["records"] += 1
            content_rows.append((normalized_content_hash(row), bit))
            alert_id = (row.get("alert_id") or "").strip()
            if alert_id:
                id_rows.append((sha256(alert_id), bit))
            else:
                stats["missing_alert_ids"] += 1
            if len(content_rows) >= batch_size:
                insert_batch(conn, content_rows, id_rows)
                content_rows.clear()
                id_rows.clear()
            if stats["records"] % progress_every == 0:
                elapsed = max(time.monotonic() - started, 0.01)
                print(f"  {split}: {stats['records']:,} rows, {stats['records']/elapsed:,.0f} rows/s", flush=True)
    if content_rows:
        insert_batch(conn, content_rows, id_rows)
    print(f"  {split}: finished {stats['records']:,} rows in {time.monotonic()-started:.1f}s", flush=True)
    return stats


def stats_for(conn, table, bit):
    unique = conn.execute(f"SELECT COUNT(*) FROM {table} WHERE (mask & ?) != 0", (bit,)).fetchone()[0]
    return unique


def pair_count(conn, table, pair_mask):
    return conn.execute(
        f"SELECT COUNT(*) FROM {table} WHERE (mask & ?) = ?", (pair_mask, pair_mask)
    ).fetchone()[0]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", type=Path, default=Path("data/raw/external/salad_soc"))
    parser.add_argument("--report", type=Path, default=Path("data/processed/external_audit_v2/salad_split_leakage_v2.json"))
    parser.add_argument("--batch-size", type=int, default=5000)
    parser.add_argument("--progress-every", type=int, default=100000)
    args = parser.parse_args()
    if args.batch_size < 1 or args.progress_every < 1:
        parser.error("batch-size and progress-every must be positive")
    paths = {"train": args.root / "salad_train.csv", "val": args.root / "salad_val.csv", "test": args.root / "salad_test.csv"}
    for path in paths.values():
        if not path.is_file():
            parser.error(f"Missing file: {path}")
    result = {
        "purpose": "SALAD-SOC exact normalized-content and alert-ID split overlap audit",
        "excluded_content_fields": ["alert_id"],
        "splits": {}, "pairwise": {},
        "limitations": ["Not a semantic or template similarity audit", "Same alert_id across splits is reported separately", "Only exact canonical CSV field-value matches are detected"],
    }
    with tempfile.TemporaryDirectory(prefix="salad_leakage_v2_") as tmp:
        db_path = Path(tmp) / "membership.sqlite3"
        conn = sqlite3.connect(str(db_path))
        try:
            conn.execute("PRAGMA journal_mode=OFF")
            conn.execute("PRAGMA synchronous=OFF")
            conn.execute("PRAGMA temp_store=FILE")
            conn.execute("CREATE TABLE content(hash BLOB PRIMARY KEY, mask INTEGER NOT NULL, occurrences INTEGER NOT NULL) WITHOUT ROWID")
            conn.execute("CREATE TABLE alert_ids(hash BLOB PRIMARY KEY, mask INTEGER NOT NULL, occurrences INTEGER NOT NULL) WITHOUT ROWID")
            print("SALAD-SOC V2: indexed membership audit", flush=True)
            for split, bit in SPLITS:
                print(f"Scanning {paths[split]}...", flush=True)
                result["splits"][split] = scan(conn, paths[split], split, bit, args.batch_size, args.progress_every)
            print("Counting split memberships (two sequential table scans)...", flush=True)
            for split, bit in SPLITS:
                content_unique = stats_for(conn, "content", bit)
                id_unique = stats_for(conn, "alert_ids", bit)
                result["splits"][split]["unique_content_signatures"] = content_unique
                result["splits"][split]["duplicate_content_occurrences"] = result["splits"][split]["records"] - content_unique
                result["splits"][split]["unique_alert_ids"] = id_unique
                result["splits"][split]["duplicate_id_occurrences"] = result["splits"][split]["records"] - result["splits"][split]["missing_alert_ids"] - id_unique
            for left, right, mask in PAIRS:
                result["pairwise"][f"{left}_vs_{right}"] = {
                    "shared_unique_content_signatures": pair_count(conn, "content", mask),
                    "shared_unique_alert_ids": pair_count(conn, "alert_ids", mask),
                }
        finally:
            conn.close()
    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.report.write_text(json.dumps(result, indent=2), encoding="utf-8")
    print("\n" + "=" * 62 + "\nSALAD-SOC THREE-WAY LEAKAGE REPORT V2\n" + "=" * 62)
    for split, values in result["splits"].items():
        print(f"\n{split.upper()}")
        for key, value in values.items():
            print(f"  {key}: {value:,}")
    for pair, values in result["pairwise"].items():
        print(f"\n{pair}")
        for key, value in values.items():
            print(f"  {key}: {value:,}")
    print(f"\nSaved report: {args.report}\nSOURCE CSV FILES UNCHANGED")


if __name__ == "__main__":
    main()
