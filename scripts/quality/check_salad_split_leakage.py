#!/usr/bin/env python3
"""Read-only source audit; writes a temporary SQLite index and JSON report."""
import argparse
import csv
import hashlib
import json
import sqlite3
import tempfile
from pathlib import Path

SPLITS = ("train", "val", "test")
PAIRS = (("train", "val"), ("train", "test"), ("val", "test"))

def digest(value):
    return hashlib.sha256(value.encode("utf-8")).hexdigest()

def content_hash(row):
    # Keep consistent with the previous val/test check.
    normalized = json.dumps(
        {k: v for k, v in row.items() if k != "alert_id"},
        sort_keys=True,
        ensure_ascii=False
    )
    return digest(normalized)

def process_file(conn, split, path):
    stats = {
        "records": 0,
        "missing_alert_ids": 0,
        "duplicate_content_within_split": 0,
        "duplicate_ids_within_split": 0,
    }

    with path.open(
        "r", encoding="utf-8-sig",
        errors="replace", newline=""
    ) as f:
        reader = csv.DictReader(f)

        if not reader.fieldnames:
            raise ValueError(f"Missing CSV header: {path}")
        if "alert_id" not in reader.fieldnames:
            raise ValueError(f"Missing alert_id column: {path}")

        batch = []
        for row in reader:
            stats["records"] += 1
            identifier = (row.get("alert_id") or "").strip()
            if not identifier:
                stats["missing_alert_ids"] += 1

            batch.append((
                split,
                content_hash(row),
                digest(identifier) if identifier else None,
            ))

            if len(batch) >= 5000:
                insert_batch(conn, batch)
                batch.clear()

            if stats["records"] % 250000 == 0:
                print(
                    f"  {split}: {stats['records']:,} records",
                    flush=True
                )

        if batch:
            insert_batch(conn, batch)

    stats["duplicate_content_within_split"] = conn.execute(
        """
        SELECT COALESCE(SUM(n - 1), 0)
        FROM (
            SELECT COUNT(*) AS n
            FROM records
            WHERE split = ?
            GROUP BY content_hash
            HAVING COUNT(*) > 1
        )
        """, (split,)
    ).fetchone()[0]

    stats["duplicate_ids_within_split"] = conn.execute(
        """
        SELECT COALESCE(SUM(n - 1), 0)
        FROM (
            SELECT COUNT(*) AS n
            FROM records
            WHERE split = ? AND id_hash IS NOT NULL
            GROUP BY id_hash
            HAVING COUNT(*) > 1
        )
        """, (split,)
    ).fetchone()[0]

    return stats

def insert_batch(conn, batch):
    with conn:
        conn.executemany(
            "INSERT INTO records VALUES (?, ?, ?)",
            batch
        )

def overlap(conn, left, right, column):
    return conn.execute(
        f"""
        SELECT COUNT(*)
        FROM (
            SELECT DISTINCT {column}
            FROM records
            WHERE split = ? AND {column} IS NOT NULL
        ) a
        INNER JOIN (
            SELECT DISTINCT {column}
            FROM records
            WHERE split = ? AND {column} IS NOT NULL
        ) b
        ON a.{column} = b.{column}
        """,
        (left, right)
    ).fetchone()[0]

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--root", type=Path,
        default=Path("data/raw/external/salad_soc")
    )
    parser.add_argument(
        "--report", type=Path,
        default=Path(
            "data/processed/external_audit_v2/"
            "salad_split_leakage.json"
        )
    )
    args = parser.parse_args()

    paths = {
        "train": args.root / "salad_train.csv",
        "val": args.root / "salad_val.csv",
        "test": args.root / "salad_test.csv",
    }
    for path in paths.values():
        if not path.is_file():
            raise FileNotFoundError(path)

    # Temporary index is removed automatically after completion.
    with tempfile.TemporaryDirectory(
        prefix="salad_leakage_"
    ) as tmp:
        db_path = Path(tmp) / "hashes.sqlite3"
        conn = sqlite3.connect(str(db_path))

        try:
            conn.execute("PRAGMA journal_mode=DELETE")
            conn.execute("PRAGMA synchronous=OFF")
            conn.execute(
                """
                CREATE TABLE records (
                    split TEXT NOT NULL,
                    content_hash TEXT NOT NULL,
                    id_hash TEXT
                )
                """
            )

            result = {
                "purpose": "SALAD-SOC exact split leakage audit",
                "hash_excluded_fields": ["alert_id"],
                "splits": {},
                "pairwise": {},
                "limitations": [
                    "Exact normalized-content comparison only",
                    "Does not detect semantic or template-level overlap",
                    "Shared IDs are reported separately",
                    "No source data is modified"
                ],
            }

            for split in SPLITS:
                print(f"\nScanning {paths[split]}...", flush=True)
                result["splits"][split] = process_file(
                    conn, split, paths[split]
                )

            conn.execute(
                "CREATE INDEX idx_content ON records(content_hash)"
            )
            conn.execute(
                "CREATE INDEX idx_id ON records(id_hash)"
            )
            conn.execute(
                "CREATE INDEX idx_split ON records(split)"
            )

            print("\nChecking cross-split overlap...", flush=True)

            for left, right in PAIRS:
                key = f"{left}_vs_{right}"
                result["pairwise"][key] = {
                    "shared_unique_content_signatures": overlap(
                        conn, left, right, "content_hash"
                    ),
                    "shared_unique_alert_ids": overlap(
                        conn, left, right, "id_hash"
                    )
                }

            args.report.parent.mkdir(
                parents=True, exist_ok=True
            )
            args.report.write_text(
                json.dumps(result, indent=2),
                encoding="utf-8"
            )

            print("\n" + "=" * 65)
            print("SALAD-SOC THREE-WAY LEAKAGE REPORT")
            print("=" * 65)

            for split, stats in result["splits"].items():
                print(f"\n{split.upper()}:")
                for key, value in stats.items():
                    print(f"  {key}: {value:,}")

            for pair, stats in result["pairwise"].items():
                print(f"\n{pair}:")
                for key, value in stats.items():
                    print(f"  {key}: {value:,}")

            print(f"\nSaved report: {args.report}")
            print("SOURCE DATA UNCHANGED")

        finally:
            conn.close()

if __name__ == "__main__":
    main()
