#!/usr/bin/env python3
"""AEGIS SOC-X: reproducible, review-only SALAD-SOC pilot candidate preparation.

No training merge, no checkpoint changes, and no access to SALAD val/test rows.
Uses reservoir sampling over the entire SALAD training CSV; O(750) memory.
"""
import argparse
import csv
import hashlib
import json
import random
import re
from collections import Counter
from pathlib import Path

SENSITIVE = {'is_malicious', 'triage_decision', 'severity', 'attack_category',
             'mitre_tactic', 'mitre_technique', 'label', 'ground_truth', 'target'}
EVIDENCE = ('alert_description', 'src_ip', 'dst_ip', 'protocol', 'timestamp')
EXPECTED = {'false': ('suppress', 'none'), 'true': (None, None)}


def stable_json(x):
    return json.dumps(x, sort_keys=True, ensure_ascii=False, separators=(',', ':'))


def sha(x):
    return hashlib.sha256(x.encode('utf-8')).hexdigest()


def reservoir_put(buckets, seen, key, record, limit, rng):
    seen[key] += 1
    b = buckets[key]
    if len(b) < limit:
        b.append(record)
    else:
        j = rng.randrange(seen[key])
        if j < limit:
            b[j] = record


def norm(x):
    return str(x or '').strip()


def load_protected(path):
    """Load hashes of existing protected SOC examples, without assuming a schema."""
    hashes = set()
    if not path.exists():
        raise FileNotFoundError(f'Protected split not found: {path}')
    with path.open(encoding='utf-8') as f:
        for lineno, line in enumerate(f, 1):
            if not line.strip():
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError as e:
                raise ValueError(f'{path}:{lineno}: {e}') from e
            hashes.add(sha(stable_json(obj)))
            if isinstance(obj, dict):
                for field in ('instruction', 'input', 'output', 'response', 'prompt',
                              'alert_description', 'text', 'content'):
                    value = obj.get(field)
                    if isinstance(value, str) and value.strip():
                        hashes.add(sha(value.strip().casefold()))
    return hashes


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--root', type=Path, default=Path('.'))
    p.add_argument('--seed', type=int, default=42)
    p.add_argument('--benign', type=int, default=250)
    p.add_argument('--malicious', type=int, default=500)
    p.add_argument('--out', type=Path,
                   default=Path('data/processed/soc_training_vnext/salad_pilot_review'))
    p.add_argument('--protected-val', type=Path,
                   default=Path('data/processed/soc_curated_v3/soc_curated_v3_splits_v2/validation.jsonl'))
    p.add_argument('--protected-test', type=Path,
                   default=Path('data/processed/soc_curated_v3/soc_curated_v3_splits_v2/test.jsonl'))
    p.add_argument('--skip-protected-check', action='store_true',
                   help='Only for inspection; marks candidates as UNVERIFIED and blocks approval')
    a = p.parse_args()
    root = a.root.resolve()
    src = root / 'data/raw/external/salad_soc/salad_train.csv'
    if not src.is_file():
        p.error(f'SALAD training CSV not found: {src}')
    if a.benign < 1 or a.malicious < 1:
        p.error('Both sample sizes must be positive')
    protected = set()
    protected_paths = []
    if not a.skip_protected_check:
        for rel in (a.protected_val, a.protected_test):
            path = rel if rel.is_absolute() else root / rel
            if not path.is_file():
                p.error(f'Protected split not found: {path}. Supply --protected-val and --protected-test with actual paths; do not skip protection for training approval.')
            protected_paths.append(str(path))
            protected.update(load_protected(path))
    rng = random.Random(a.seed)
    buckets = {'false': [], 'true': []}
    seen = Counter()
    rejected = Counter()
    total = 0
    with src.open(encoding='utf-8-sig', errors='replace', newline='') as f:
        reader = csv.DictReader(f)
        required = set(EVIDENCE) | {'is_malicious', 'triage_decision', 'severity'}
        absent = required - set(reader.fieldnames or [])
        if absent:
            p.error(f'Missing expected columns: {sorted(absent)}')
        for row in reader:
            total += 1
            cls = norm(row.get('is_malicious')).lower()
            if cls not in buckets:
                rejected['unrecognized_malicious_label'] += 1
                continue
            decision = norm(row.get('triage_decision')).lower()
            severity = norm(row.get('severity')).lower()
            if cls == 'false' and (decision != 'suppress' or severity != 'none'):
                rejected['unexpected_benign_label_combination'] += 1
                continue
            if cls == 'true' and (decision not in ('investigate', 'escalate') or severity not in ('low', 'medium', 'high', 'critical')):
                rejected['unexpected_malicious_label_combination'] += 1
                continue
            evidence = {k: norm(row.get(k)) for k in EVIDENCE}
            if not all(evidence.values()):
                rejected['missing_evidence'] += 1
                continue
            description = evidence['alert_description']
            # Exact protected checks; semantic/template similarity requires separate review.
            if protected and (sha(description.casefold()) in protected or
                              sha(stable_json(row)) in protected):
                rejected['protected_exact_match'] += 1
                continue
            item = {
                'source': 'salad_soc', 'source_split': 'train',
                'source_alert_id_hash': sha(norm(row.get('alert_id'))),
                'source_row_number': total + 1,
                'evidence': evidence,
                'reference': {
                    'is_malicious': cls,
                    'triage_decision': decision,
                    'severity': severity,
                    'attack_category': norm(row.get('attack_category')),
                    'mitre_tactic': norm(row.get('mitre_tactic')),
                },
            }
            reservoir_put(buckets, seen, cls, item,
                          a.benign if cls == 'false' else a.malicious, rng)
            if total % 250000 == 0:
                print(f'  scanned {total:,} train rows', flush=True)
    if len(buckets['false']) < a.benign or len(buckets['true']) < a.malicious:
        p.error(f'Insufficient eligible examples: {dict((k, len(v)) for k,v in buckets.items())}')
    selected = buckets['false'] + buckets['true']
    rng.shuffle(selected)
    output = a.out if a.out.is_absolute() else root / a.out
    output.mkdir(parents=True, exist_ok=True)
    candidate_path = output / 'salad_pilot_candidates.jsonl'
    review_path = output / 'salad_pilot_review.jsonl'
    counts = Counter()
    with candidate_path.open('w', encoding='utf-8') as fc, review_path.open('w', encoding='utf-8') as fr:
        for i, item in enumerate(selected, 1):
            evidence = item['evidence']
            prompt = ('Assess this security alert using only the observable evidence. '
                      'Return maliciousness, triage decision, severity, supporting evidence, '
                      'uncertainties, and recommended next investigation steps. '
                      'Do not infer facts not present in the alert.\n\n' +
                      '\n'.join(f'{k}: {v}' for k, v in evidence.items()))
            ref = item['reference']
            # Labels are references, NOT verified reasoning or approved response text.
            candidate = {
                'candidate_id': f'salad-pilot-{i:04d}',
                'instruction': prompt,
                'reference_labels': ref,
                'source': 'salad_soc',
                'source_split': 'train',
                'source_alert_id_hash': item['source_alert_id_hash'],
                'source_row_number': item['source_row_number'],
                'status': 'PENDING_HUMAN_REVIEW',
                'training_approved': False,
            }
            review = {
                'candidate_id': candidate['candidate_id'],
                'source_row_number': item['source_row_number'],
                'review_status': 'PENDING',
                'evidence_supports_labels': None,
                'label_leakage_in_description': None,
                'template_or_semantic_duplicate': None,
                'reasoning_response_written_and_checked': False,
                'review_notes': '',
            }
            counts[ref['is_malicious']] += 1
            fc.write(json.dumps(candidate, ensure_ascii=False) + '\n')
            fr.write(json.dumps(review, ensure_ascii=False) + '\n')
    report = {
        'status': 'REVIEW_ONLY_NOT_TRAINING_APPROVED',
        'source': str(src), 'source_rows_scanned': total, 'seed': a.seed,
        'eligible_rows_seen_by_class': dict(seen), 'selected_by_class': dict(counts),
        'rejected': dict(rejected),
        'protected_split_files': protected_paths,
        'protected_exact_check_performed': not a.skip_protected_check,
        'limitations': [
            'No semantic or template duplicate detection',
            'Protected check compares raw alert description to selected protected text fields and full-row JSON hashes; differing formats can escape detection',
            'Alert descriptions may contain answer leakage; human review required',
            'Reference labels are not independently validated or justified',
            'No SFT responses are generated and no training merge is performed',
            'Random reservoir is class-balanced by requested counts, not attack category or severity',
        ],
        'candidate_file': str(candidate_path), 'review_file': str(review_path),
    }
    (output / 'selection_report.json').write_text(json.dumps(report, indent=2), encoding='utf-8')
    print('\nSALAD-SOC PILOT CANDIDATES — REVIEW ONLY')
    print(f'Scanned: {total:,}; selected: {len(selected):,}; by class: {dict(counts)}')
    print(f'Protected split files verified: {len(protected_paths)}')
    print(f'Candidates: {candidate_path}')
    print(f'Review checklist: {review_path}')
    print(f'Report: {output / "selection_report.json"}')
    print('NO TRAINING MERGE OR MODEL CHANGES PERFORMED')

if __name__ == '__main__':
    main()
