#!/usr/bin/env python3
"""
Autonomous SOC Agent — External Dataset Quality Auditor & Safe Merger
Run from the project root:
    python scripts/quality/evaluate_external_datasets.py
Optional:
    python scripts/quality/evaluate_external_datasets.py --root . --sample-rows 10000
    python scripts/quality/evaluate_external_datasets.py --merge
    python scripts/quality/evaluate_external_datasets.py --merge --min-score 70

SAFETY:
- Never modifies or deletes source datasets.
- Writes reports and derived outputs under data/processed/external_audit/.
- Does NOT claim that structural checks prove factual correctness.
- Raw telemetry is not automatically converted into fabricated instruction/answer pairs.
- Only records already containing a usable instruction/input/output (or prompt/completion)
  pair can enter the SFT merge. Other datasets are catalogued as auxiliary/RAG sources.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import math
import re
import statistics
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

try:
    import pandas as pd
except ImportError:
    pd = None

try:
    import pyarrow.parquet as pq
except ImportError:
    pq = None


# ---------------------------------------------------------------------------
# Dataset registry
# Keep names/slugs stable. Place downloaded files in:
# data/raw/external/<slug>/
# ---------------------------------------------------------------------------

DATASETS = {
    "salad_soc": {
        "name": "SALAD-SOC",
        "role": "sft_candidate",
        "relevance": 15,
        "coverage": 9,
        "evidence": 7,
        "provenance": 7,
        "license_note": "Verify the dataset card/repository license before redistribution.",
        "url": "https://huggingface.co/datasets/nutthakorn7/SALAD-SOC",
        "notes": "SOC alert classification/triage. Inspect derived labels, template language and split leakage.",
    },
    "witfoo_precinct6_2m": {
        "name": "WitFoo Precinct6 (2M)",
        "role": "auxiliary",
        "relevance": 15,
        "coverage": 10,
        "evidence": 10,
        "provenance": 8,
        "license_note": "Verify dataset card and permitted reuse before redistribution.",
        "url": "https://huggingface.co/datasets/witfoo/precinct6-cybersecurity",
        "notes": "SOC events and incident graphs; label provenance and class imbalance require scrutiny.",
    },
    "witfoo_precinct6_100m": {
        "name": "WitFoo Precinct6 (100M)",
        "role": "auxiliary",
        "relevance": 15,
        "coverage": 10,
        "evidence": 10,
        "provenance": 8,
        "license_note": "Verify dataset card and permitted reuse before redistribution.",
        "url": "https://huggingface.co/datasets/witfoo/precinct6-cybersecurity-100m",
        "notes": "Large production-derived telemetry. Audit a representative sample before processing all records.",
    },
    "lanl_multisource": {
        "name": "LANL Multi-Source Cybersecurity Events",
        "role": "auxiliary",
        "relevance": 14,
        "coverage": 10,
        "evidence": 10,
        "provenance": 9,
        "license_note": "Check LANL dataset terms and citation requirements.",
        "url": "https://csr.lanl.gov/data/cyber1/",
        "notes": "Cross-source identity/process/network event correlation; raw logs need scenario reconstruction.",
    },
    "idea_ids": {
        "name": "IDEA Intrusion Detection Alerts",
        "role": "auxiliary",
        "relevance": 14,
        "coverage": 9,
        "evidence": 8,
        "provenance": 8,
        "license_note": "Check the dataset's specific reuse terms.",
        "url": "https://data.mendeley.com/datasets/p6tym3fghz/1",
        "notes": "Normalised IDS alerts and enrichment; labels/ground truth may be limited.",
    },
    "cse_cic_ids2018": {
        "name": "CSE-CIC-IDS2018",
        "role": "auxiliary",
        "relevance": 13,
        "coverage": 9,
        "evidence": 8,
        "provenance": 9,
        "license_note": "Follow UNB redistribution/citation conditions.",
        "url": "https://www.unb.ca/cic/datasets/ids-2018.html",
        "notes": "Network flows, PCAPs and host logs; distinguish labelled flow tables from unlabelled logs.",
    },
    "cert_insider_threat": {
        "name": "CERT Insider Threat",
        "role": "auxiliary",
        "relevance": 12,
        "coverage": 8,
        "evidence": 8,
        "provenance": 8,
        "license_note": "Check the exact release's terms and citation.",
        "url": "https://doi.org/10.1184/R1/12841247.v1",
        "notes": "Insider-threat scenarios and answer keys; synthetic scenario data.",
    },
    "darpa_optc": {
        "name": "DARPA OpTC",
        "role": "auxiliary",
        "relevance": 13,
        "coverage": 9,
        "evidence": 9,
        "provenance": 8,
        "license_note": "Check the original release terms.",
        "url": "https://fkie-cad.github.io/COMIDDS/content/datasets/optc/",
        "notes": "Endpoint and network telemetry; very large; use sampled processing.",
    },
    "ember": {
        "name": "EMBER Malware",
        "role": "auxiliary",
        "relevance": 9,
        "coverage": 6,
        "evidence": 7,
        "provenance": 9,
        "license_note": "Check the repository license for the specific version.",
        "url": "https://github.com/elastic/ember",
        "notes": "Structured PE features for malware classification; not natural-language SOC reasoning.",
    },
    "loghub": {
        "name": "LogHub",
        "role": "auxiliary",
        "relevance": 9,
        "coverage": 7,
        "evidence": 6,
        "provenance": 8,
        "license_note": "Licensing may differ by constituent log; verify per source.",
        "url": "https://github.com/logpai/loghub",
        "notes": "General system logs; not all records are security events.",
    },
    "microsoft_guide": {
        "name": "Microsoft Security Incident Prediction / GUIDE (identity to verify)",
        "role": "structured",
        "relevance": 13,
        "coverage": 8,
        "evidence": 7,
        "provenance": 8,
        "license_note": "Verify the exact dataset URL, terms and attribution.",
        "url": "https://github.com/microsoft/",
        "notes": "Registry entry for the Microsoft SOC dataset discussed earlier; confirm exact dataset identity.",
    },
    "soc_audit_11k": {
        "name": "SOC Audit 11K",
        "role": "rag_candidate",
        "relevance": 5,
        "coverage": 4,
        "evidence": 5,
        "provenance": 8,
        "license_note": "Check Hugging Face card; previously reported Apache-2.0.",
        "url": "https://huggingface.co/datasets/harleygilpin/soc-audit-11k",
        "notes": "SOC 2/GRC audit instruction data, not operational alert triage.",
    },
}

# Only these eight datasets participate in the current AEGIS SOC-X audit.
# DARPA OpTC and LANL remain in the historical registry but are excluded.
SELECTED_DATASETS = (
    "microsoft_soc_dataset",
    "salad_soc",
    "witfoo_precinct6_2m",
    "cse_cic_ids2018",
    "idea_ids",
    "ember",
    "loghub",
    "soc_audit_11k",
)

# Preserve the existing Microsoft registry metadata, but map to the actual folder.
DATASETS["microsoft_soc_dataset"] = {
    **DATASETS["microsoft_guide"],
    "name": "Microsoft SOC / GUIDE (release identity to verify)",
}


# 100-point scorecard. Some dimensions are metadata priors; others are measured.
# Automated score is a screening score, not a factual correctness certificate.
WEIGHTS = {
    "soc_task_relevance": 15,
    "label_and_target_reliability": 15,
    "evidence_grounding": 10,
    "diversity_and_coverage": 10,
    "provenance_and_traceability": 10,
    "schema_and_parseability": 10,
    "duplicate_and_leakage_risk": 10,
    "class_balance": 5,
    "license_and_reuse_clarity": 5,
    "usable_scale": 10,
}

SUPPORTED = {".jsonl", ".json", ".csv", ".tsv", ".parquet", ".log", ".txt", ".xml", ".graphml"}
TEXT_EXTENSIONS = {".log", ".txt"}
LABEL_KEYS = {
    "label", "class", "target", "category", "severity", "verdict",
    "is_malicious", "attack", "ground_truth", "decision", "disposition",
}
EVIDENCE_KEYS = {
    "event", "log", "raw_log", "message", "description", "details", "full_log",
    "command_line", "process", "src_ip", "source_ip", "dst_ip", "destination_ip",
    "timestamp", "host", "user", "username", "event_id", "rule_id",
}
INSTRUCTION_KEYS = ("instruction", "prompt", "question", "task")
INPUT_KEYS = ("input", "context", "alert", "log", "event", "query")
OUTPUT_KEYS = ("output", "response", "completion", "answer", "target")


def sha256_file(path: Path, chunk_size: int = 1024 * 1024) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while chunk := f.read(chunk_size):
            h.update(chunk)
    return h.hexdigest()


def safe_text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, (dict, list)):
        return json.dumps(value, ensure_ascii=False, sort_keys=True)
    return str(value).strip()


def first_present(row: dict, candidates: Iterable[str]) -> str:
    for key in candidates:
        value = safe_text(row.get(key))
        if value:
            return value
    return ""


def find_files(folder: Path) -> list[Path]:
    if not folder.exists():
        return []
    return sorted(
        p for p in folder.rglob("*")
        if p.is_file() and p.suffix.lower() in SUPPORTED
        and not any(part.startswith(".") or part in {".git", "__pycache__"} for part in p.parts)
    )


def iter_json_records(path: Path, limit: int):
    if path.suffix.lower() == ".jsonl":
        with path.open("r", encoding="utf-8", errors="replace") as f:
            for i, line in enumerate(f):
                if i >= limit:
                    break
                if line.strip():
                    try:
                        obj = json.loads(line)
                        if isinstance(obj, dict):
                            yield obj
                        else:
                            yield {"_value": obj}
                    except json.JSONDecodeError:
                        yield {"_parse_error": line[:500]}
    else:
        with path.open("r", encoding="utf-8", errors="replace") as f:
            data = json.load(f)
        if isinstance(data, list):
            yield from data[:limit]
        elif isinstance(data, dict):
            # Common dataset wrappers
            for key in ("data", "records", "events", "alerts", "train", "examples"):
                if isinstance(data.get(key), list):
                    yield from data[key][:limit]
                    return
            yield data


def iter_csv_records(path: Path, limit: int):
    delimiter = "\t" if path.suffix.lower() == ".tsv" else ","
    with path.open("r", encoding="utf-8", errors="replace", newline="") as f:
        sample = f.read(8192)
        f.seek(0)
        try:
            dialect = csv.Sniffer().sniff(sample, delimiters=",\t;|")
        except csv.Error:
            dialect = csv.excel_tab if delimiter == "\t" else csv.excel
        reader = csv.DictReader(f, dialect=dialect)
        for i, row in enumerate(reader):
            if i >= limit:
                break
            yield dict(row)


def iter_parquet_records(path: Path, limit: int):
    if pq is not None:
        pf = pq.ParquetFile(path)
        remaining = limit
        for batch in pf.iter_batches(batch_size=min(2048, limit)):
            rows = batch.to_pylist()
            for row in rows[:remaining]:
                yield row
            remaining -= len(rows)
            if remaining <= 0:
                break
        return
    if pd is not None:
        frame = pd.read_parquet(path)
        yield from frame.head(limit).to_dict(orient="records")
        return
    raise RuntimeError("Parquet requires pyarrow or pandas with a parquet engine.")


def iter_records(path: Path, limit: int):
    ext = path.suffix.lower()
    if ext in {".jsonl", ".json"}:
        yield from iter_json_records(path, limit)
    elif ext in {".csv", ".tsv"}:
        yield from iter_csv_records(path, limit)
    elif ext == ".parquet":
        yield from iter_parquet_records(path, limit)
    elif ext in TEXT_EXTENSIONS:
        with path.open("r", encoding="utf-8", errors="replace") as f:
            for i, line in enumerate(f):
                if i >= limit:
                    break
                if line.strip():
                    yield {"message": line.rstrip("\n"), "_raw_text_line": True}
    elif ext in {".xml", ".graphml"}:
        # XML/GraphML is catalogued, not flattened into fake training examples.
        yield {"_xml_document": True, "_file": path.name}
    else:
        return


def sample_dataset(files: list[Path], limit: int):
    samples = []
    errors = []
    remaining = limit
    for path in files:
        if remaining <= 0:
            break
        try:
            rows = list(iter_records(path, remaining))
            samples.extend(rows)
            remaining -= len(rows)
        except Exception as exc:
            errors.append({"file": str(path), "error": str(exc)[:500]})
    return samples, errors


def normalized_signature(row: dict) -> str:
    # Stable content signature, excluding volatile IDs/timestamps where possible.
    ignored = re.compile(r"(^id$|_id$|timestamp|^time$|^date$|uuid)", re.I)
    clean = {str(k): safe_text(v).lower() for k, v in row.items() if not ignored.search(str(k))}
    return json.dumps(clean, sort_keys=True, ensure_ascii=False)


def score_dataset(slug: str, files: list[Path], sample: list[dict], errors: list[dict], root: Path):
    meta = DATASETS[slug]
    total_bytes = sum(p.stat().st_size for p in files)
    keys = Counter()
    labels = Counter()
    signatures = Counter()
    parse_errors = 0
    empty_rows = 0
    evidence_rows = 0
    instruction_rows = 0
    category_counts = Counter()
    missing_values = 0
    cell_count = 0

    for row in sample:
        if "_parse_error" in row:
            parse_errors += 1
            continue
        if not any(safe_text(v) for v in row.values()):
            empty_rows += 1
        keys.update(row.keys())
        for k, v in row.items():
            cell_count += 1
            if not safe_text(v):
                missing_values += 1
            if str(k).lower() in LABEL_KEYS and safe_text(v):
                labels[safe_text(v)[:120]] += 1
            if str(k).lower() in EVIDENCE_KEYS and safe_text(v):
                evidence_rows += 1
        if first_present(row, INSTRUCTION_KEYS) and first_present(row, OUTPUT_KEYS):
            instruction_rows += 1
        cat = first_present(row, ("category", "label", "class", "attack_type", "severity"))
        if cat:
            category_counts[cat[:100]] += 1
        signatures[normalized_signature(row)] += 1

    n = len(sample)
    unique_ratio = len(signatures) / max(n - parse_errors, 1)
    duplicate_rate = 1.0 - unique_ratio
    missing_rate = missing_values / max(cell_count, 1)
    evidence_ratio = evidence_rows / max(n, 1)
    label_ratio = sum(labels.values()) / max(n, 1)
    instruction_ratio = instruction_rows / max(n, 1)
    parse_rate = 1.0 - parse_errors / max(n, 1)

    # Structural score /10
    structure = 10 * parse_rate * (1 - min(missing_rate, 0.8))
    # Completeness/labels /15: presence only; semantic correctness remains unverified.
    label_score = 15 * min(1.0, label_ratio / 0.80)
    # Evidence /10: proportion of sampled rows carrying at least one useful evidence field.
    evidence_score = 10 * min(1.0, evidence_ratio)
    # Diversity /10: unique signatures, with a conservative cap.
    diversity_score = 10 * min(1.0, unique_ratio / 0.90)
    # Duplication / leakage risk /10
    duplicate_score = 10 * max(0.0, 1.0 - duplicate_rate * 2.0)
    # Class balance /5. Neutral 2.5 when no class label exists.
    if len(labels) >= 2:
        probs = [c / sum(labels.values()) for c in labels.values()]
        entropy = -sum(p * math.log(p) for p in probs if p > 0)
        max_entropy = math.log(len(probs))
        balance_score = 5 * (entropy / max_entropy if max_entropy else 0)
    else:
        balance_score = 2.5
    # Usable scale /10 from sampled rows and file size, not full dataset row count.
    scale_score = 10 * min(1.0, math.log10(max(n, 1) + 1) / 4.0)
    # Provenance and license are registry priors; manual verification is still required.
    provenance_score = float(meta["provenance"]) * (0.5 if errors else 1.0)
    license_score = 2.5  # conservative until license is manually verified
    # Task relevance and coverage are project-specific expert priors in registry.
    relevance_score = float(meta["relevance"])
    coverage_score = float(meta["coverage"])

    scores = {
        "soc_task_relevance": relevance_score,
        "label_and_target_reliability": label_score,
        "evidence_grounding": evidence_score,
        "diversity_and_coverage": min(10.0, diversity_score * 0.5 + coverage_score * 0.5),
        "provenance_and_traceability": provenance_score,
        "schema_and_parseability": structure,
        "duplicate_and_leakage_risk": duplicate_score,
        "class_balance": balance_score,
        "license_and_reuse_clarity": license_score,
        "usable_scale": scale_score,
    }
    total = round(sum(scores.values()), 2)

    # Hard gates: a score alone cannot make data safe for SFT.
    license_verified = False
    usable_sft = instruction_ratio >= 0.50 and n >= 50 and not errors
    if meta["role"] != "sft_candidate":
        usable_sft = False
    if slug == "salad_soc":
        # SALAD is not guaranteed to be instruction/response format.
        usable_sft = instruction_ratio >= 0.50 and n >= 50 and not errors

    if total >= 75 and usable_sft and license_verified:
        decision = "SFT_CANDIDATE_PENDING_SEMANTIC_REVIEW"
    elif total >= 60:
        decision = "AUXILIARY_OR_RAG_CANDIDATE"
    else:
        decision = "HOLD_FOR_REVIEW"

    report = {
        "slug": slug,
        "name": meta["name"],
        "role": meta["role"],
        "url": meta["url"],
        "notes": meta["notes"],
        "license_note": meta["license_note"],
        "files_found": len(files),
        "sampled_records": n,
        "sample_limit": None,
        "total_file_bytes": total_bytes,
        "total_file_mb": round(total_bytes / (1024 * 1024), 2),
        "sampled_schema_keys": dict(keys.most_common(100)),
        "label_distribution_sample": dict(labels.most_common(100)),
        "category_distribution_sample": dict(category_counts.most_common(100)),
        "sampled_instruction_output_records": instruction_rows,
        "sampled_instruction_output_ratio": round(instruction_ratio, 4),
        "sampled_evidence_field_ratio": round(evidence_ratio, 4),
        "sampled_missing_cell_ratio": round(missing_rate, 4),
        "sampled_exact_normalized_duplicate_rate": round(duplicate_rate, 4),
        "parse_errors": parse_errors,
        "empty_rows": empty_rows,
        "file_errors": errors,
        "scores": {k: round(v, 2) for k, v in scores.items()},
        "total_score": total,
        "license_verified": license_verified,
        "semantic_label_validation": "NOT_PERFORMED",
        "human_review": "REQUIRED",
        "decision": decision,
        "limitations": [
            "Scores are screening estimates, not independent factual validation.",
            "Label presence does not prove label correctness.",
            "Sampled duplicate checks do not prove global deduplication.",
            "Train/test leakage requires source split and scenario-family analysis.",
            "License must be checked against the exact downloaded release.",
            "Raw telemetry must not be turned into fabricated analyst responses.",
        ],
    }
    return report


def convert_sft_rows(slug: str, files: list[Path], limit_per_file: int = 1_000_000):
    """Only preserve existing instruction/response pairs. Never invent target answers."""
    output = []
    for path in files:
        try:
            for row in iter_records(path, limit_per_file):
                if not isinstance(row, dict):
                    continue
                instruction = first_present(row, INSTRUCTION_KEYS)
                user_input = first_present(row, INPUT_KEYS)
                response = first_present(row, OUTPUT_KEYS)
                if not instruction or not response:
                    continue
                if not user_input:
                    user_input = safe_text(row.get("context") or row.get("prompt"))
                if not user_input:
                    continue
                category = first_present(row, ("category", "task", "label")) or "external_unclassified"
                output.append({
                    "instruction": instruction,
                    "input": user_input,
                    "output": response,
                    "source": f"external_{slug}",
                    "category": category,
                    "provenance": {
                        "source_file": path.name,
                        "source_dataset": DATASETS[slug]["name"],
                        "source_url": DATASETS[slug]["url"],
                        "human_verified": False,
                        "conversion": "field_mapping_only",
                    },
                })
        except Exception:
            continue
    return output


def write_json(path: Path, payload: Any):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def write_jsonl(path: Path, rows: Iterable[dict]):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as f:
        for row in rows:
            f.write(json.dumps(row, ensure_ascii=False) + "\n")


def load_local_metadata(folder: Path):
    """Optional user-authored metadata override; never auto-assumes license approval."""
    meta_path = folder / "dataset_meta.json"
    if not meta_path.exists():
        return {}
    try:
        return json.loads(meta_path.read_text(encoding="utf-8"))
    except Exception:
        return {}


def main():
    parser = argparse.ArgumentParser(description="Audit external SOC datasets and safely merge SFT-ready records.")
    parser.add_argument("--root", default=".", help="Project root (default: current directory)")
    parser.add_argument("--sample-rows", type=int, default=10000, help="Maximum sampled rows per dataset")
    parser.add_argument("--min-score", type=float, default=70.0, help="Minimum score for SFT candidate consideration")
    parser.add_argument("--merge", action="store_true", help="Write separate SFT candidate and auxiliary inventory outputs")
    args = parser.parse_args()

    root = Path(args.root).resolve()
    external_root = root / "data" / "raw" / "external"
    output_root = root / "data" / "processed" / "external_audit"
    output_root.mkdir(parents=True, exist_ok=True)

    print("=" * 76)
    print("AUTONOMOUS SOC AGENT — EXTERNAL DATASET QUALITY AUDIT")
    print("Project root:", root)
    print("External data:", external_root)
    print("Sample rows per dataset:", args.sample_rows)
    print("=" * 76)

    reports = []
    all_sft_rows = []
    auxiliary_inventory = []
    for slug in SELECTED_DATASETS:
        meta = DATASETS[slug]
        folder = external_root / slug
        files = find_files(folder)
        print(f"\n[{meta['name']}]")
        if not files:
            print("  NOT FOUND — expected files under", folder)
            reports.append({
                "slug": slug, "name": meta["name"], "status": "NOT_DOWNLOADED",
                "expected_directory": str(folder), "url": meta["url"],
                "total_score": None, "decision": "NOT_EVALUATED",
            })
            continue

        sample, errors = sample_dataset(files, args.sample_rows)
        report = score_dataset(slug, files, sample, errors, root)
        report["sample_limit"] = args.sample_rows
        # Apply optional exact-release metadata, but license approval requires explicit true.
        local_meta = load_local_metadata(folder)
        report["license_verified"] = local_meta.get("license_verified") is True
        report["license_name"] = local_meta.get("license_name")
        report["dataset_version"] = local_meta.get("version")
        report["dataset_card_url"] = local_meta.get("dataset_card_url", meta["url"])
        report["human_review_status"] = local_meta.get("human_review_status", "PENDING")
        sft_eligible = (
            report["total_score"] >= args.min_score
            and report["license_verified"]
            and meta["role"] == "sft_candidate"
            and report["sampled_records"] >= 50
            and report["sampled_instruction_output_ratio"] >= 0.50
            and report["parse_errors"] == 0
            and not report["file_errors"]
        )
        if sft_eligible:
            report["decision"] = "SFT_CANDIDATE_PENDING_SEMANTIC_REVIEW"
        elif report["total_score"] >= 60:
            report["decision"] = "AUXILIARY_OR_RAG_CANDIDATE"
        else:
            report["decision"] = "HOLD_FOR_REVIEW"

        reports.append(report)
        print(f"  Sampled rows: {report['sampled_records']:,}")
        print(f"  Score: {report['total_score']}/100")
        print(f"  Decision: {report['decision']}")
        print(f"  SFT-shaped rows: {report['sampled_instruction_output_records']:,}")
        print(f"  Parse errors: {report['parse_errors']:,}")

        if args.merge:
            auxiliary_inventory.append({
                "slug": slug,
                "name": meta["name"],
                "decision": report["decision"],
                "score": report["total_score"],
                "role": meta["role"],
                "files": [str(p.relative_to(root)) for p in files],
                "note": meta["notes"],
            })
            # SFT only if explicit license verification + instruction format + score threshold.
            if sft_eligible:
                rows = convert_sft_rows(slug, files)
                all_sft_rows.extend(rows)
                report["converted_sft_rows"] = len(rows)
            else:
                report["converted_sft_rows"] = 0

    # Existing project data remains separate; this script does not silently append it.
    timestamp = datetime.now(timezone.utc).isoformat()
    summary = {
        "generated_at_utc": timestamp,
        "project": "Autonomous SOC Analyst Agent (Human-Gated)",
        "scorecard_weights": WEIGHTS,
        "sample_rows_per_dataset": args.sample_rows,
        "minimum_score_for_sft_consideration": args.min_score,
        "selected_datasets": list(SELECTED_DATASETS),
        "excluded_datasets": ["darpa_optc", "lanl_multisource"],
        "reports": reports,
        "global_caveats": [
            "This is an automated first-pass audit.",
            "Sampling consumes records in sorted file order and may not represent all files, classes or splits.",
            "No semantic or expert factual verification is performed.",
            "No original data or existing project dataset is modified.",
            "Raw telemetry is not automatically converted into SFT answers.",
            "Only explicit instruction/input/output rows can be considered for SFT merging.",
            "A separate human review and leakage-resistant split are required before training.",
        ],
    }
    write_json(output_root / "dataset_quality_report.json", summary)

    # Machine-readable scorecard table
    flat = []
    for r in reports:
        if r.get("total_score") is not None:
            flat.append({
                "dataset": r["name"],
                "score": r["total_score"],
                "decision": r["decision"],
                "sampled_records": r.get("sampled_records", 0),
                "instruction_output_ratio": r.get("sampled_instruction_output_ratio", 0),
                "duplicate_rate": r.get("sampled_exact_normalized_duplicate_rate", 0),
                "license_verified": r.get("license_verified", False),
            })
    write_json(output_root / "dataset_scorecard_summary.json", flat)

    if args.merge:
        # Do not merge raw/auxiliary data into SFT. Export only eligible instruction pairs.
        merged_path = output_root / "external_sft_candidates.jsonl"
        write_jsonl(merged_path, all_sft_rows)
        write_json(output_root / "auxiliary_dataset_inventory.json", auxiliary_inventory)
        print("\nMerge outputs:")
        print("  SFT candidate rows:", len(all_sft_rows))
        print("  SFT file:", merged_path)
        print("  Auxiliary inventory:", output_root / "auxiliary_dataset_inventory.json")
        print("  NOTE: Existing curated SOC/MITRE data was not modified or merged.")

    print("\nReports written to:", output_root)
    print("Review dataset_quality_report.json before any training.")
    print("A passing score does NOT mean factual accuracy or human approval.")


if __name__ == "__main__":
    main()
