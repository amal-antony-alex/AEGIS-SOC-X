#!/usr/bin/env python3
"""AEGIS SOC-X: one CPU training run mixing 8 external sources + approved SOC SFT.

All external datasets use next-token domain modeling of selected *input/telemetry*
fields (NOT fabricated instruction-response targets). Approved SOC data uses masked
response-only SFT. Source files are streamed, never loaded in full. Existing base
checkpoints and protected validation/test files are never modified or read.

--full-pass reads each selected external training/unspecified source record once.
It can require weeks/months on CPU; it is not an ETA or performance guarantee.
"""
from __future__ import annotations
import argparse
import csv
import hashlib
import json
import os
import random
import re
import signal
import sys
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

REGISTRY = {
    "microsoft_soc_dataset": ["GUIDE_Train.csv"],
    "salad_soc": ["salad_train.csv"],
    "witfoo_precinct6_2m": ["signals/signals.parquet"],
    "cse_cic_ids2018": ["processed/*TrafficForML_CICFlowMeter.csv"],
    "idea_ids": ["dataset.idea/dataset.idea"],
    "ember": ["ember2018/train_features_*.jsonl"],
    "loghub": ["repository/*/*_2k.log_structured.csv"],
    "soc_audit_11k": ["dataset.jsonl"],
}
SOC_SOURCE = "soc_approved"
SOC_PATH = "data/processed/soc_training_vnext/soc_approved_train.jsonl"
TOKENIZER_PATH = "ai/tiny_llm/tokenizer/artifacts/cyber_bpe/tokenizer.json"
DEFAULT_BASE = "ai/tiny_llm/checkpoints/soc_approved_pilot_v1/best_validation.pt"
DEFAULT_OUT = "ai/tiny_llm/checkpoints/all_8_external_joint_cpu_v1"
SCHEDULE = [
    SOC_SOURCE, "microsoft_soc_dataset", "salad_soc", SOC_SOURCE,
    "witfoo_precinct6_2m", "cse_cic_ids2018", SOC_SOURCE,
    "idea_ids", "ember", "loghub", "soc_audit_11k",
]
# External labels are not validated reasoning targets. Exclude them from
# telemetry language modeling, avoiding straightforward answer-field copying.
TARGET_FIELDS = {
    "label", "labels", "target", "class", "incidentgrade", "is_malicious",
    "attack_category", "triage_decision", "severity", "mitre_tactic",
    "mitre_technique", "mitretechniques", "disposition", "disposition_category",
    "is_false_positive", "label_binary", "avclass", "ground_truth",
    "reference_labels", "decision", "verdict", "category", "attack",
}
OMIT_FIELDS = {"id", "alert_id", "incidentid", "row_id", "index", "unnamed: 0"}
STOP_REQUESTED = False


def utc_now():
    return datetime.now(timezone.utc).isoformat()


def signal_stop(_signum, _frame):
    global STOP_REQUESTED
    STOP_REQUESTED = True
    print("\nStop requested: will checkpoint after current optimizer update.", flush=True)


def resolve_files(root):
    base = root / "data/raw/external"
    sources = {}
    missing = []
    for slug, patterns in REGISTRY.items():
        found = []
        for pattern in patterns:
            found.extend(p for p in sorted((base / slug).glob(pattern)) if p.is_file())
        found = list(dict.fromkeys(found))
        if not found:
            missing.append(f"{slug}: {patterns}")
        for p in found:
            s = p.name.lower()
            # Only files explicitly described by this train-only registry can enter.
            if ("test" in s or "validation" in s or re.search(r"(^|[_\-.])val([_\-.]|$)", s)):
                raise ValueError(f"Refusing held-out-looking external file: {p}")
        sources[slug] = found
    sft = root / SOC_PATH
    if not sft.is_file():
        missing.append(str(sft))
    if missing:
        raise FileNotFoundError("Missing required sources; no training started:\n  " + "\n  ".join(missing))
    sources[SOC_SOURCE] = [sft]
    return sources


def file_manifest(root, sources):
    out = {}
    for slug, paths in sources.items():
        out[slug] = [
            {"path": str(p.relative_to(root)), "size_bytes": p.stat().st_size,
             "mtime_ns": p.stat().st_mtime_ns}
            for p in paths
        ]
    return out


def read_rows(path):
    suffix = path.suffix.lower()
    if suffix in (".jsonl", ".idea"):
        with path.open("r", encoding="utf-8-sig", errors="replace") as f:
            for lineno, line in enumerate(f, 1):
                if not line.strip():
                    continue
                try:
                    obj = json.loads(line)
                except json.JSONDecodeError as exc:
                    raise ValueError(f"Invalid JSON at {path}:{lineno}: {exc}") from exc
                if isinstance(obj, dict):
                    yield obj
                else:
                    yield {"content": obj}
    elif suffix == ".csv":
        with path.open("r", encoding="utf-8-sig", errors="replace", newline="") as f:
            reader = csv.DictReader(f)
            if not reader.fieldnames:
                raise ValueError(f"CSV has no header: {path}")
            for row in reader:
                yield row
    elif suffix == ".parquet":
        try:
            import pyarrow.parquet as pq
        except ImportError as exc:
            raise RuntimeError("Parquet input requires: python -m pip install pyarrow") from exc
        pf = pq.ParquetFile(path)
        for batch in pf.iter_batches(batch_size=128):
            for row in batch.to_pylist():
                yield row
    else:
        raise ValueError(f"Unsupported input format: {path}")


def value_to_strings(prefix, value, depth=0):
    """Flatten a small bounded view of a record, not huge EMBER vector arrays."""
    if value is None:
        return
    if isinstance(value, dict):
        if depth >= 2:
            yield prefix, f"object with {len(value)} fields"
        else:
            for key, child in list(value.items())[:28]:
                yield from value_to_strings(f"{prefix}.{key}", child, depth + 1)
    elif isinstance(value, list):
        if len(value) <= 6 and all(isinstance(x, (str, int, float, bool)) for x in value):
            yield prefix, ", ".join(str(x) for x in value)
        else:
            yield prefix, f"list of {len(value)} entries"
    else:
        text = re.sub(r"\s+", " ", str(value)).strip()
        if text and text.casefold() not in ("none", "nan", "null"):
            yield prefix, text[:260]


def external_text(slug, row, char_cap):
    pieces = [f"Dataset: {slug}", "Security record:"]
    budget = char_cap - len("\n".join(pieces))
    fields = 0
    for key, value in row.items():
        k = str(key).strip()
        if k.casefold() in TARGET_FIELDS or k.casefold() in OMIT_FIELDS:
            continue
        for field, content in value_to_strings(k, value):
            if fields >= 40 or budget <= 25:
                break
            part = f"{field}: {content}"[:min(300, budget)]
            pieces.append(part)
            budget -= len(part) + 1
            fields += 1
        if fields >= 40 or budget <= 25:
            break
    return "\n".join(pieces) if fields else None


def soc_tokens(row, tokenizer, context):
    for field in ("instruction", "input", "output"):
        if not isinstance(row.get(field), str) or not row[field].strip():
            raise ValueError(f"Approved SOC row missing nonempty {field}")
    intro = "Instruction:\n" + row["instruction"] + "\n\nInput:\n"
    context_text = row["input"] + "\n\nResponse:\n"
    prefix = tokenizer.encode(intro, add_bos=True, add_eos=False)
    event = tokenizer.encode(context_text, add_bos=False, add_eos=False)
    target = tokenizer.encode(row["output"], add_bos=False, add_eos=True)
    if len(target) >= context:
        raise ValueError("SOC response exceeds context, will not silently truncate target")
    room = context - len(target)
    if len(prefix) > room:
        prefix = prefix[:room]
        event = []
    else:
        event = event[:room - len(prefix)]
    prompt = prefix + event
    return prompt + target, [-100] * len(prompt) + target, len(prompt) < len(prefix) + len(tokenizer.encode(context_text, add_bos=False, add_eos=False))


def external_tokens(slug, row, tokenizer, context, char_cap):
    text = external_text(slug, row, char_cap)
    if text is None:
        return None
    ids = tokenizer.encode(text, add_bos=True, add_eos=True)
    if len(ids) < 2:
        return None
    # Context truncation is counted and disclosed. Avoid oversized input tensors.
    truncated = len(ids) > context
    if truncated:
        ids = ids[:context]
    return ids, ids.copy(), truncated


class StreamCursor:
    """Constant-memory stream, with restart via the per-source consumed-row count."""
    def __init__(self, slug, paths, position=0, completed=False, cycles=0):
        self.slug = slug
        self.paths = paths
        self.position = position
        self.completed = completed
        self.cycles = cycles
        self._iter = None
        self.total_yielded = 0
        self.skipped_empty = 0
        self.truncated = 0

    def _begin(self):
        def iterator():
            for p in self.paths:
                yield from read_rows(p)
        stream = iterator()
        # Restoration skips only within this source, never materializing all rows.
        if self.position:
            print(f"Restoring {self.slug}: skipping {self.position:,} consumed rows...", flush=True)
            for _ in range(self.position):
                try:
                    next(stream)
                except StopIteration as exc:
                    raise ValueError(f"Resume cursor beyond EOF for {self.slug}") from exc
        self._iter = stream

    def next(self):
        if self.completed:
            return None
        if self._iter is None:
            self._begin()
        while True:
            try:
                row = next(self._iter)
                self.position += 1
                self.total_yielded += 1
                return row
            except StopIteration:
                self.cycles += 1
                if self.slug != SOC_SOURCE:
                    self.completed = True
                    self._iter = None
                    return None
                self.position = 0
                self._iter = None
                self._begin()
                try:
                    row = next(self._iter)
                except StopIteration as exc:
                    raise ValueError("Approved SOC SFT source is empty") from exc
                self.position = 1
                self.total_yielded += 1
                return row

    def snapshot(self):
        return {"position": self.position, "completed": self.completed,
                "cycles": self.cycles, "total_yielded": self.total_yielded,
                "skipped_empty": self.skipped_empty, "truncated": self.truncated}


def construct_cursors(sources, state=None):
    state = state or {}
    out = {}
    for slug, paths in sources.items():
        old = state.get(slug, {})
        c = StreamCursor(slug, paths, old.get("position", 0),
                         old.get("completed", False), old.get("cycles", 0))
        c.total_yielded = old.get("total_yielded", 0)
        c.skipped_empty = old.get("skipped_empty", 0)
        c.truncated = old.get("truncated", 0)
        out[slug] = c
    return out


def train(args, root, sources, manifest):
    import torch
    import torch.nn.functional as F
    from ai.tiny_llm.model.tiny_llm_small import TinyLLMSmall
    from ai.tiny_llm.tokenizer.cyber_bpe_tokenizer import CyberBPETokenizer

    torch.set_num_threads(args.threads)
    torch.manual_seed(args.seed)
    random.seed(args.seed)
    checkpoint_file = root / args.base_checkpoint
    tokenizer_file = root / TOKENIZER_PATH
    if not checkpoint_file.is_file() or not tokenizer_file.is_file():
        raise FileNotFoundError("Base checkpoint or tokenizer artifact missing")
    tokenizer = CyberBPETokenizer(tokenizer_file)
    model_ckpt = torch.load(checkpoint_file, map_location="cpu", weights_only=True)
    vocab = int(model_ckpt["vocab_size"])
    max_seq = int(model_ckpt["max_seq_len"])
    if tokenizer.vocab_size != vocab:
        raise ValueError(f"Tokenizer mismatch: tokenizer={tokenizer.vocab_size}, checkpoint={vocab}")
    if not (16 <= args.external_context <= max_seq):
        raise ValueError(f"External context must be 16..{max_seq}")
    model = TinyLLMSmall(vocab_size=vocab, embed_dim=128, num_layers=2,
                         num_heads=4, ff_dim=512, max_seq_len=max_seq, dropout=0.1)
    model.load_state_dict(model_ckpt["model_state_dict"], strict=True)
    model.train()
    optimizer = torch.optim.AdamW(model.parameters(), lr=args.lr, weight_decay=0.01)
    out = root / args.output
    out.mkdir(parents=True, exist_ok=True)
    latest = out / "latest.pt"
    config = {"version": 1, "seed": args.seed, "lr": args.lr,
              "accum": args.accum, "threads": args.threads,
              "external_context": args.external_context, "external_chars": args.external_chars,
              "base_checkpoint": args.base_checkpoint, "max_seq": max_seq,
              "source_manifest": manifest, "schedule": SCHEDULE}
    manifest_path = out / "run_config.json"
    if args.resume:
        if not latest.is_file() or not manifest_path.is_file():
            raise FileNotFoundError("No existing run to resume (missing latest.pt or run_config.json)")
        previous_config = json.loads(manifest_path.read_text(encoding="utf-8"))
        if previous_config != config:
            raise ValueError("Resume config/source files changed. Refusing incompatible resume.")
        old = torch.load(latest, map_location="cpu", weights_only=True)
        model.load_state_dict(old["model_state_dict"])
        optimizer.load_state_dict(old["optimizer_state_dict"])
        torch.set_rng_state(old["torch_rng_state"])
        step = int(old["updates"])
        micro_count = int(old["micro_count"])
        cursors = construct_cursors(sources, old["cursors"])
        print(f"RESUMED: update={step:,}, microbatches={micro_count:,}", flush=True)
    else:
        if latest.exists() or manifest_path.exists():
            raise FileExistsError(f"Output run exists: {out}. Use --resume; existing runs cannot be overwritten.")
        manifest_path.write_text(json.dumps(config, indent=2) + "\n", encoding="utf-8")
        step = 0
        micro_count = 0
        cursors = construct_cursors(sources)
        print(f"INITIALIZED from {checkpoint_file}", flush=True)
    log_path = out / "metrics.jsonl"

    def checkpoint():
        state = {"updates": step, "micro_count": micro_count,
                 "model_state_dict": model.state_dict(),
                 "optimizer_state_dict": optimizer.state_dict(),
                 "torch_rng_state": torch.get_rng_state(),
                 "cursors": {k: v.snapshot() for k, v in cursors.items()},
                 "saved_utc": utc_now(), "vocab_size": vocab, "max_seq_len": max_seq}
        temp = out / "latest.tmp"
        torch.save(state, temp)
        os.replace(temp, latest)
        print(f"CHECKPOINT update={step:,} -> {latest}", flush=True)

    print(f"CPU threads={args.threads}, context SOC={max_seq}, external={args.external_context}", flush=True)
    print("Train mode: raw external domain LM + approved response-masked SOC SFT", flush=True)
    print("Strict excludes: DARPA OpTC, LANL Multi-Source, external official val/test, protected SOC val/test", flush=True)
    print(f"Stop: {'one pass of every external source' if args.full_pass else f'{args.max_updates:,} optimizer updates'}", flush=True)
    if args.full_pass and args.max_updates:
        raise ValueError("Use --max-updates 0 together with --full-pass")
    started = time.monotonic()
    losses = []
    window_labels = Counter()
    stopped_because = "unknown"
    try:
        while True:
            if not args.full_pass and step >= args.max_updates:
                stopped_because = "update_budget"
                break
            if all(cursors[k].completed for k in REGISTRY):
                stopped_because = "all_external_sources_consumed"
                break
            optimizer.zero_grad(set_to_none=True)
            processed_in_update = 0
            update_loss = 0.0
            while processed_in_update < args.accum:
                slug = SCHEDULE[micro_count % len(SCHEDULE)]
                micro_count += 1
                cursor = cursors[slug]
                if cursor.completed:
                    if all(cursors[k].completed for k in REGISTRY):
                        break
                    continue
                row = cursor.next()
                if row is None:
                    continue
                if slug == SOC_SOURCE:
                    ids, labels, truncated = soc_tokens(row, tokenizer, max_seq)
                else:
                    tokens = external_tokens(slug, row, tokenizer,
                                             args.external_context, args.external_chars)
                    if tokens is None:
                        cursor.skipped_empty += 1
                        continue
                    ids, labels, truncated = tokens
                cursor.truncated += int(truncated)
                if len(ids) < 2 or all(v == -100 for v in labels[1:]):
                    cursor.skipped_empty += 1
                    continue
                x = torch.tensor(ids, dtype=torch.long).unsqueeze(0)
                y = torch.tensor(labels, dtype=torch.long).unsqueeze(0)
                logits = model(x)
                loss = F.cross_entropy(logits[:, :-1, :].contiguous().reshape(-1, vocab),
                                       y[:, 1:].contiguous().reshape(-1), ignore_index=-100)
                (loss / args.accum).backward()
                update_loss += float(loss.item())
                processed_in_update += 1
                window_labels[slug] += 1
            if processed_in_update == 0:
                stopped_because = "no_more_data"
                break
            # If final update contains fewer examples, correct the loss scaling.
            if processed_in_update != args.accum:
                correction = args.accum / processed_in_update
                for p in model.parameters():
                    if p.grad is not None:
                        p.grad.mul_(correction)
            torch.nn.utils.clip_grad_norm_(model.parameters(), 1.0)
            optimizer.step()
            step += 1
            losses.append(update_loss / processed_in_update)
            if step % args.log_every == 0 or STOP_REQUESTED:
                elapsed = max(1, time.monotonic() - started)
                mean_loss = sum(losses) / len(losses)
                item = {"utc": utc_now(), "updates": step,
                        "micro_count": micro_count, "avg_loss_window": round(mean_loss, 6),
                        "updates_per_sec_window": round(len(losses) / elapsed, 4),
                        "source_examples_window": dict(window_labels),
                        "completed_external": [k for k in REGISTRY if cursors[k].completed],
                        "source_consumption": {k: v.total_yielded for k, v in cursors.items()}}
                with log_path.open("a", encoding="utf-8") as f:
                    f.write(json.dumps(item) + "\n")
                print(f"update={step:,}, loss={mean_loss:.4f}, consumed={item['source_consumption']}, "
                      f"completed={len(item['completed_external'])}/8", flush=True)
                losses.clear()
                window_labels.clear()
                started = time.monotonic()
            if step % args.checkpoint_every == 0 or STOP_REQUESTED:
                checkpoint()
            if STOP_REQUESTED:
                stopped_because = "signal_received"
                break
    except BaseException:
        print("RUN INTERRUPTED unexpectedly. The previous completed-update checkpoint remains valid; "
              "do not checkpoint partially consumed microbatches.", flush=True)
        raise
    checkpoint()
    summary = {"ended_utc": utc_now(), "reason": stopped_because,
               "optimizer_updates": step, "micro_count": micro_count,
               "source_counts": {k: c.snapshot() for k, c in cursors.items()},
               "note": "External objectives are unsupervised domain LM; no external SOC labels approved as SFT."}
    (out / "status.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print("STATUS:", json.dumps({"reason": stopped_because, "updates": step,
                                  "external_completed": sum(cursors[k].completed for k in REGISTRY)}), flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path("."))
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--resume", action="store_true")
    parser.add_argument("--full-pass", action="store_true")
    parser.add_argument("--max-updates", type=int, default=20000,
                        help="Optimizer updates; set 0 with --full-pass")
    parser.add_argument("--accum", type=int, default=4,
                        help="Sequential microbatches per optimizer step; 4 is CPU-friendly")
    parser.add_argument("--threads", type=int, default=4)
    parser.add_argument("--external-context", type=int, default=256)
    parser.add_argument("--external-chars", type=int, default=1800)
    parser.add_argument("--lr", type=float, default=2e-5)
    parser.add_argument("--seed", type=int, default=20261115)
    parser.add_argument("--log-every", type=int, default=100)
    parser.add_argument("--checkpoint-every", type=int, default=500)
    parser.add_argument("--base-checkpoint", default=DEFAULT_BASE)
    parser.add_argument("--output", default=DEFAULT_OUT)
    a = parser.parse_args()
    if a.accum < 1 or a.threads < 1 or a.log_every < 1 or a.checkpoint_every < 1:
        parser.error("accum, threads, log-every and checkpoint-every must be positive")
    if a.max_updates < 0 or (a.full_pass and a.max_updates != 0) or (not a.full_pass and a.max_updates == 0):
        parser.error("For a complete one-pass run, use --full-pass --max-updates 0")
    if not (100 <= a.external_chars <= 20000) or not (0 < a.lr <= 1e-3):
        parser.error("Invalid external-chars or learning rate")
    root = a.root.resolve()
    if not (root / "ai/tiny_llm/model/tiny_llm_small.py").is_file():
        parser.error(f"Run from the AEGIS SOC-X project root: {root}")
    sources = resolve_files(root)
    manifest = file_manifest(root, sources)
    print("=== AEGIS SOC-X: JOINT CPU TRAINING SOURCE PREFLIGHT ===")
    for slug, paths in sources.items():
        size = sum(p.stat().st_size for p in paths)
        print(f"  {slug:<24} {len(paths):>3} files {size / 1e9:>8.3f} GB", flush=True)
        # Each source is parsed once for a representative structural smoke check.
        try:
            item = next(iter(read_rows(paths[0])))
            if slug == SOC_SOURCE:
                assert all(isinstance(item.get(k), str) and item[k].strip() for k in ("instruction", "input", "output"))
            else:
                if external_text(slug, item, a.external_chars) is None:
                    raise ValueError("First source record has no usable non-target fields")
        except StopIteration as exc:
            raise ValueError(f"Source appears empty: {paths[0]}") from exc
    print("No DARPA or LANL source paths were selected.", flush=True)
    if a.dry_run:
        print("DRY RUN PASSED. No datasets or checkpoints modified.", flush=True)
        return
    signal.signal(signal.SIGTERM, signal_stop)
    signal.signal(signal.SIGINT, signal_stop)
    train(a, root, sources, manifest)


if __name__ == "__main__":
    main()
