#!/usr/bin/env python3
"""AEGIS SOC-X external dataset second-pass auditor (read-only source access).

Usage from project root:
    python evaluate_external_datasets_v2.py --root .
    python evaluate_external_datasets_v2.py --root . --sample-rows 1000 --scan-rows 200000

Sampling is bounded-prefix reservoir sampling per file, NOT a full-dataset census.
Official train/validation/test files are always reported separately.
No SFT generation, merge, license approval, or training is performed.
"""
from __future__ import annotations
import argparse
import csv
import hashlib
import json
import random
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

DATASETS = {
    'microsoft_soc_dataset': [('GUIDE_Train.csv','train','csv'),('GUIDE_Test.csv','test','csv')],
    'salad_soc': [('salad_train.csv','train','csv'),('salad_val.csv','validation','csv'),('salad_test.csv','test','csv')],
    'witfoo_precinct6_2m': [('signals/signals.parquet','unspecified','parquet')],
    'cse_cic_ids2018': [('processed/*TrafficForML_CICFlowMeter.csv','day','csv')],
    'idea_ids': [('dataset.idea/dataset.idea','unspecified','jsonl')],
    'ember': [('ember2018/train_features_*.jsonl','train','jsonl'),('ember2018/test_features.jsonl','test','jsonl')],
    'loghub': [('repository/*/*_2k.log_structured.csv','source','csv')],
    'soc_audit_11k': [('dataset.jsonl','unspecified','jsonl')],
}
LABEL_FIELDS = {
    'microsoft_soc_dataset': ['IncidentGrade','Category','MitreTechniques'],
    'salad_soc': ['is_malicious','attack_category','triage_decision','severity','mitre_tactic'],
    'witfoo_precinct6_2m': ['label_binary','disposition','disposition_category','is_false_positive','severity'],
    'cse_cic_ids2018': ['Label'],
    'idea_ids': ['Category','Format'],
    'ember': ['label','avclass'],
    'loghub': ['Level','EventId'],
    'soc_audit_11k': [],
}
SENSITIVE = {'ipaddress','ip4','ip6','src_ip','dst_ip','accountname','accountupn','username','sha256','md5','id','alertid','incidentid'}

def scalar(v):
    if v is None: return '<NULL>'
    if isinstance(v, bool): return str(v).lower()
    if isinstance(v, list): return '|'.join(map(str,v[:5]))[:120] if v else '<EMPTY>'
    if isinstance(v, dict): return '<OBJECT>'
    s = str(v).strip()
    return s[:120] if s else '<EMPTY>'

def read_csv(path, max_rows):
    with path.open('r', encoding='utf-8-sig', errors='replace', newline='') as f:
        snippet=f.read(8192); f.seek(0)
        try: dialect=csv.Sniffer().sniff(snippet, delimiters=',;\t|')
        except csv.Error: dialect=csv.excel
        reader=csv.DictReader(f,dialect=dialect)
        for i,row in enumerate(reader):
            if i>=max_rows: break
            yield row

def read_jsonl(path,max_rows):
    with path.open('r',encoding='utf-8',errors='replace') as f:
        for i,line in enumerate(f):
            if i>=max_rows: break
            if not line.strip(): continue
            try:
                obj=json.loads(line)
                yield obj if isinstance(obj,dict) else {'_parse_error':'not_object'}
            except (ValueError,TypeError): yield {'_parse_error':'invalid_json'}

def read_parquet(path,max_rows):
    try: import pyarrow.parquet as pq
    except ImportError as exc: raise RuntimeError('Install pyarrow in your project venv: pip install pyarrow') from exc
    pf=pq.ParquetFile(path)
    seen=0
    for batch in pf.iter_batches(batch_size=min(512,max_rows)):
        for row in batch.to_pylist():
            if seen>=max_rows: return
            yield row; seen+=1

def fingerprint(row,slug):
    # Approximate duplicate signature; excludes volatile IDs and timestamps.
    # Hash only; raw event contents never written to reports.
    excluded={'id','alert_id','incidentid','alertid','timestamp','detecttime','event_time','time','date','sha256','md5'}
    clean={str(k):v for k,v in row.items() if str(k).lower() not in excluded and not str(k).lower().endswith('_id')}
    try: payload=json.dumps(clean,sort_keys=True,ensure_ascii=False,default=str)
    except Exception: payload=str(clean)
    return hashlib.blake2b(payload.encode('utf-8',errors='replace'),digest_size=12).hexdigest()

def audit_file(path,slug,split,sample_rows,scan_rows,seed):
    kind='parquet' if path.suffix=='.parquet' else 'jsonl' if path.suffix in ('.jsonl','.idea') else 'csv'
    read={'csv':read_csv,'jsonl':read_jsonl,'parquet':read_parquet}[kind]
    rng=random.Random(seed)
    reservoir=[]; seen=0; parse_errors=0
    for row in read(path,scan_rows):
        if not isinstance(row,dict) or '_parse_error' in row:
            parse_errors+=1; continue
        seen+=1
        if len(reservoir)<sample_rows: reservoir.append(row)
        else:
            index=rng.randrange(seen)
            if index<sample_rows: reservoir[index]=row
    labels={k:Counter() for k in LABEL_FIELDS[slug]}
    present=Counter(); missing=Counter(); fingerprints=Counter()
    sft_shaped=0
    for row in reservoir:
        present.update(row.keys())
        for key in labels:
            v=row.get(key)
            if v is None or v=='' or v==[]:
                missing[key]+=1
            else: labels[key][scalar(v)]+=1
        if row.get('instruction') and (row.get('response') or row.get('output')): sft_shaped+=1
        fingerprints[fingerprint(row,slug)]+=1
    n=len(reservoir)
    return {
        'file':str(path),'split':split,'format':kind,'file_bytes':path.stat().st_size,
        'rows_scanned':seen,'sampled_rows':n,'parse_errors_in_scan':parse_errors,
        'sampled_schema_fields':sorted(present),
        'label_counts_in_sample':{k:dict(v.most_common(100)) for k,v in labels.items()},
        'missing_label_counts_in_sample':dict(missing),
        'sft_shaped_sampled_rows':sft_shaped,
        'approximate_duplicate_count_in_sample':sum(v-1 for v in fingerprints.values()),
        'sampling_method':'uniform reservoir from first scan_rows records of this file',
        'scan_limit_reached':seen>=scan_rows,
        'caveat':'Counts describe sampled scanned prefix only, not entire file. Duplicates are approximate.'
    }

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--root',default='.')
    p.add_argument('--sample-rows',type=int,default=1000,help='Reservoir size per file')
    p.add_argument('--scan-rows',type=int,default=200000,help='Maximum records scanned per file')
    p.add_argument('--seed',type=int,default=42)
    args=p.parse_args()
    if args.sample_rows<1 or args.scan_rows<args.sample_rows: p.error('Require 1 <= --sample-rows <= --scan-rows')
    root=Path(args.root).resolve(); base=root/'data/raw/external'
    output=root/'data/processed/external_audit_v2'; output.mkdir(parents=True,exist_ok=True)
    reports=[]
    print('AEGIS SOC-X — EXTERNAL DATASET AUDIT V2')
    print('Source:',base,'\nReport:',output)
    print('Sample per file:',args.sample_rows,'| Max scanned per file:',args.scan_rows)
    for slug,patterns in DATASETS.items():
        print('\n['+slug+']',flush=True)
        entries=[]; used=set()
        for pattern,split,_ in patterns:
            for path in sorted((base/slug).glob(pattern)):
                if not path.is_file() or path in used: continue
                used.add(path)
                try:
                    report=audit_file(path,slug,split,args.sample_rows,args.scan_rows,args.seed)
                    report['file']=str(path.relative_to(root))
                    print(' ',path.name,'split=',split,'scanned=',report['rows_scanned'],'sample=',report['sampled_rows'],flush=True)
                    entries.append(report)
                except Exception as exc:
                    print('  ERROR:',path.name,':',exc,flush=True)
                    entries.append({'file':str(path.relative_to(root)),'split':split,'error':str(exc)[:500]})
        if not entries: print('  NO MATCHING FILES',flush=True)
        reports.append({'dataset':slug,'files':entries,'file_count':len(entries)})
    result={
        'generated_at_utc':datetime.now(timezone.utc).isoformat(),
        'purpose':'Dataset-aware second-pass screening; NOT training approval',
        'sample_rows_per_file':args.sample_rows,'scan_rows_per_file':args.scan_rows,'seed':args.seed,
        'excluded_datasets':['darpa_optc','lanl_multisource'],
        'limitations':[
            'Reservoir sampling is uniform only within the scanned prefix, not the entire dataset.',
            'Class prevalence and duplicate rates must not be extrapolated to full files.',
            'Source-provided labels are not independent ground truth.',
            'Train/test partitions remain separate; no merging or SFT conversion is performed.',
            'No licensing, semantic quality, or cross-split leakage verification is performed.'
        ],'datasets':reports}
    target=output/'dataset_aware_audit.json'
    target.write_text(json.dumps(result,indent=2,ensure_ascii=False)+'\n',encoding='utf-8')
    print('\nSaved:',target)
    print('No source datasets, training splits, or checkpoints modified.')

if __name__=='__main__': main()
