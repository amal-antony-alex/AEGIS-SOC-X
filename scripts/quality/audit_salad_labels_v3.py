#!/usr/bin/env python3
"""AEGIS SOC-X SALAD-SOC label and evidence screening (read-only source)."""
import argparse
import csv
import json
import time
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

SPLITS = ('train', 'val', 'test')
FIELDS = ('is_malicious', 'attack_category', 'triage_decision', 'severity', 'mitre_tactic')
EVIDENCE_CANDIDATES = ('alert_description', 'description', 'message', 'event_description', 'raw_log', 'log', 'event', 'evidence', 'source_ip', 'destination_ip', 'src_ip', 'dst_ip', 'protocol', 'timestamp')


def norm(value):
    return (value or '').strip().lower()


def pct(count, total):
    return round(100 * count / total, 3) if total else 0.0


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--root', type=Path, default=Path('data/raw/external/salad_soc'))
    ap.add_argument('--report', type=Path, default=Path('data/processed/external_audit_v3/salad_label_quality.json'))
    ap.add_argument('--progress-every', type=int, default=250000)
    args = ap.parse_args()
    paths = {'train': args.root / 'salad_train.csv', 'val': args.root / 'salad_val.csv', 'test': args.root / 'salad_test.csv'}
    for p in paths.values():
        if not p.is_file():
            ap.error(f'Missing source file: {p}')
    report = {'generated_at_utc': datetime.now(timezone.utc).isoformat(), 'purpose': 'Read-only label consistency and distribution screening; NOT training approval', 'source_files': {s: str(p) for s,p in paths.items()}, 'splits': {}, 'cross_split': {}, 'limitations': [
        'A label combination flagged for review is not automatically an error.',
        'This audit does not validate ground-truth correctness or evidentiary sufficiency.',
        'This audit does not measure semantic/template leakage or temporal/group leakage.',
        'No records are exported or modified; only aggregate statistics are saved.',
        'Observed distributions reflect entire files, not the previous first-200k sample.'
    ]}
    for split, path in paths.items():
        print(f'[{split}] scanning {path}', flush=True)
        start = time.monotonic()
        counts = {f: Counter() for f in FIELDS}
        missing = Counter()
        pairs = Counter()
        combinations = Counter()
        flags = Counter()
        evidence_nonempty = Counter()
        evidence_present = []
        rows = 0
        with path.open('r', encoding='utf-8-sig', errors='replace', newline='') as fh:
            reader = csv.DictReader(fh)
            headers = reader.fieldnames or []
            required = ('is_malicious', 'triage_decision', 'severity', 'attack_category')
            absent = [f for f in required if f not in headers]
            if absent:
                raise ValueError(f'{path}: missing required columns {absent}')
            evidence_present = [f for f in EVIDENCE_CANDIDATES if f in headers]
            for row in reader:
                rows += 1
                values = {f: norm(row.get(f)) for f in FIELDS}
                for field, value in values.items():
                    if value:
                        counts[field][value] += 1
                    else:
                        missing[field] += 1
                malicious, decision, severity, category = (values[k] for k in ('is_malicious', 'triage_decision', 'severity', 'attack_category'))
                pairs[(malicious, decision)] += 1
                combinations[(malicious, decision, severity)] += 1
                if malicious and malicious not in ('true', 'false', '1', '0'):
                    flags['unrecognized_malicious_label'] += 1
                if decision and decision not in ('suppress', 'investigate', 'escalate'):
                    flags['unrecognized_triage_decision'] += 1
                if severity and severity not in ('none', 'low', 'medium', 'high', 'critical'):
                    flags['unrecognized_severity'] += 1
                if malicious in ('true', '1') and decision == 'suppress':
                    flags['malicious_and_suppress_REVIEW'] += 1
                if malicious in ('false', '0') and decision == 'escalate':
                    flags['benign_and_escalate_REVIEW'] += 1
                if malicious in ('true', '1') and severity == 'none':
                    flags['malicious_and_severity_none_REVIEW'] += 1
                if malicious in ('false', '0') and severity in ('high', 'critical'):
                    flags['benign_and_high_or_critical_REVIEW'] += 1
                if malicious in ('true', '1') and category == 'benign':
                    flags['malicious_and_category_benign_REVIEW'] += 1
                if malicious in ('false', '0') and category not in ('', 'benign'):
                    flags['benign_and_nonbenign_category_REVIEW'] += 1
                for f in evidence_present:
                    if (row.get(f) or '').strip():
                        evidence_nonempty[f] += 1
                if args.progress_every > 0 and rows % args.progress_every == 0:
                    print(f'  {rows:,} rows ({rows / max(time.monotonic()-start, .001):,.0f} rows/s)', flush=True)
        report['splits'][split] = {
            'rows': rows,
            'columns': headers,
            'label_counts': {k: dict(v.most_common()) for k,v in counts.items()},
            'missing_label_counts': dict(missing),
            'malicious_vs_triage': [{'malicious': a, 'triage': b, 'count': n} for (a,b),n in pairs.most_common()],
            'malicious_triage_severity': [{'malicious': a, 'triage': b, 'severity': c, 'count': n} for (a,b,c),n in combinations.most_common()],
            'review_flags': dict(flags.most_common()),
            'evidence_field_nonempty_counts': dict(evidence_nonempty),
            'evidence_field_names_found': evidence_present,
            'elapsed_seconds': round(time.monotonic()-start, 2),
        }
        print(f'  done: {rows:,} rows, {report["splits"][split]["elapsed_seconds"]}s', flush=True)
    for field in ('is_malicious', 'triage_decision', 'severity', 'attack_category'):
        report['cross_split'][field] = {
            split: {label: {'count': n, 'percent': pct(n, report['splits'][split]['rows'])}
                    for label,n in report['splits'][split]['label_counts'][field].items()}
            for split in SPLITS
        }
    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.report.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding='utf-8')
    print('\n' + '='*66 + '\nSALAD-SOC V3 LABEL QUALITY SUMMARY\n' + '='*66)
    for split in SPLITS:
        s = report['splits'][split]
        print(f'\n{split.upper()} — {s["rows"]:,} rows')
        for f in ('is_malicious', 'triage_decision', 'severity'):
            print(f'  {f}: {s["label_counts"][f]}')
        print(f'  missing labels: {s["missing_label_counts"]}')
        print(f'  review flags: {s["review_flags"]}')
        print(f'  evidence fields nonempty: {s["evidence_field_nonempty_counts"]}')
    print(f'\nReport: {args.report}\nSource CSVs unchanged. No training data created.')

if __name__ == '__main__':
    main()
