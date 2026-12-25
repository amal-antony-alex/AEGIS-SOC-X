#!/usr/bin/env python3
"""Read-only comparison of checkpoint severity candidate likelihoods on validation."""
import argparse
import json
import math
import time
from collections import Counter
from pathlib import Path
import re
import torch
import torch.nn.functional as F

LABELS = ('Critical', 'High', 'Medium', 'Low')
CHECKPOINTS = {
    'base_v2_2': 'ai/tiny_llm/checkpoints/cyberllm_v2_2_soc_metrics_best.pt',
    'approved_pilot_v1': 'ai/tiny_llm/checkpoints/soc_approved_pilot_v1/best_validation.pt',
    'joint_20k': 'ai/tiny_llm/checkpoints/all_8_external_joint_cpu_v1/latest.pt',
}
DEFAULT_VALIDATION = 'data/processed/soc_curated_v3/sft_splits_v2/validation.jsonl'
DEFAULT_TOKENIZER = 'ai/tiny_llm/tokenizer/artifacts/cyber_bpe/tokenizer.json'
DEFAULT_OUTPUT = 'data/processed/soc_training_vnext/joint_20k_constrained_severity_validation.json'
REF = re.compile(r'^\s*Preliminary severity:\s*(Critical|High|Medium|Low)\b', re.I)

def token_ids(tok, text, bos=False):
    return tok.encode(text, add_bos=bos, add_eos=False)

def candidate_score(model, tok, prompt, label, context):
    """Mean log P(candidate continuation | prompt), including full fixed field prefix.

    Tokenize the complete prompt+candidate to avoid inconsistent BPE boundaries.
    Use a common prompt token prefix and score suffix; raise if boundary merges.
    """
    suffix = 'Preliminary severity: ' + label
    prefix_ids = token_ids(tok, prompt, bos=True)
    full_ids = token_ids(tok, prompt + suffix, bos=True)
    common = 0
    for a, b in zip(prefix_ids, full_ids):
        if a != b:
            break
        common += 1
    # Retokenization can merge the last prompt token with first suffix token.
    # Use the common token prefix as the context and score all changed suffix tokens.
    if common == 0 or common == len(full_ids):
        raise ValueError('Cannot identify nonempty candidate token suffix')
    # For exact comparability, enforce the same prompt boundary across all labels.
    # Truncate from the left only when context is exceeded; preserve the response suffix.
    prefix = full_ids[:common]
    suffix_ids = full_ids[common:]
    if len(suffix_ids) >= context:
        raise ValueError('Candidate suffix longer than context')
    available = context - len(suffix_ids)
    prefix = prefix[-available:]
    seq = prefix + suffix_ids
    if len(prefix) < 1:
        raise ValueError('No context remains before candidate')
    x = torch.tensor([seq[:-1]], dtype=torch.long)
    logits = model(x)
    if isinstance(logits, tuple):
        logits = logits[0]
    logprobs = F.log_softmax(logits[0], dim=-1)
    start = len(prefix) - 1
    positions = torch.arange(start, len(seq)-1)
    targets = torch.tensor(suffix_ids, dtype=torch.long)
    values = logprobs[positions, targets]
    return float(values.mean().item()), common, len(suffix_ids)

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--validation', default=DEFAULT_VALIDATION)
    ap.add_argument('--tokenizer', default=DEFAULT_TOKENIZER)
    ap.add_argument('--output', default=DEFAULT_OUTPUT)
    ap.add_argument('--threads', type=int, default=4)
    args = ap.parse_args()
    from ai.tiny_llm.model.tiny_llm_small import TinyLLMSmall
    from ai.tiny_llm.tokenizer.cyber_bpe_tokenizer import CyberBPETokenizer
    torch.set_num_threads(args.threads)
    tok = CyberBPETokenizer(Path(args.tokenizer))
    rows = []
    with open(args.validation, encoding='utf-8') as f:
        for line in f:
            if not line.strip():
                continue
            row = json.loads(line)
            if row.get('category') != 'severity_classification':
                continue
            match = REF.match(row['output'])
            if not match:
                raise ValueError('Missing reference severity for ' + str(row.get('scenario_id')))
            rows.append((row, match.group(1).capitalize()))
    if not rows:
        raise ValueError('No severity validation rows')
    output = Path(args.output)
    if output.exists():
        raise FileExistsError('Refusing to overwrite existing evaluation: ' + str(output))
    print('Validation records:', len(rows), flush=True)
    print('Reference distribution:', dict(Counter(gold for _, gold in rows)), flush=True)
    print('Majority-class baseline:', f'{max(Counter(g for _, g in rows).values()) / len(rows):.2%}', flush=True)
    report = {
        'protocol': 'mean_token_log_likelihood_full_field_and_label',
        'notes': 'Constrained candidate scoring; not free-form generation accuracy. Validation only, not test. Labels absent in validation cannot be assessed.',
        'validation': args.validation,
        'class_distribution': dict(Counter(gold for _, gold in rows)),
        'models': {},
    }
    for name, checkpoint_path in CHECKPOINTS.items():
        ckpt = torch.load(checkpoint_path, map_location='cpu', weights_only=True)
        vocab, context = int(ckpt['vocab_size']), int(ckpt['max_seq_len'])
        if tok.vocab_size != vocab:
            raise ValueError('Tokenizer vocab mismatch for ' + name)
        model = TinyLLMSmall(vocab_size=vocab, embed_dim=128, num_layers=2,
                             num_heads=4, ff_dim=512, max_seq_len=context, dropout=0.1)
        model.load_state_dict(ckpt['model_state_dict'], strict=True)
        model.eval()
        predictions = []
        confusion = {gold: Counter() for gold in LABELS}
        t0 = time.monotonic()
        with torch.inference_mode():
            for i, (row, gold) in enumerate(rows, 1):
                prompt = 'Instruction:\n' + row['instruction'] + '\n\nInput:\n' + row['input'] + '\n\nResponse:\n'
                scores = {}
                common_lengths = set()
                for label in LABELS:
                    score, common, n_tokens = candidate_score(model, tok, prompt, label, context)
                    scores[label] = score
                    common_lengths.add(common)
                if len(common_lengths) != 1:
                    raise ValueError('Inconsistent candidate tokenization boundary for ' + str(row.get('scenario_id')))
                predicted = max(LABELS, key=lambda label: scores[label])
                confusion[gold][predicted] += 1
                predictions.append({'scenario_id': row.get('scenario_id'), 'gold': gold,
                                    'predicted': predicted, 'candidate_mean_logprobs': scores})
                if i % 10 == 0 or i == len(rows):
                    print(f'{name}: {i}/{len(rows)}', flush=True)
        correct = sum(p['gold'] == p['predicted'] for p in predictions)
        per_class = {}
        for cls in LABELS:
            tp = confusion[cls][cls]
            support = sum(confusion[cls].values())
            predicted_total = sum(confusion[g][cls] for g in LABELS)
            precision = tp / predicted_total if predicted_total else 0.0
            recall = tp / support if support else None
            f1 = (2 * precision * recall / (precision + recall)) if recall is not None and (precision + recall) else 0.0
            per_class[cls] = {'support': support, 'precision': precision, 'recall': recall, 'f1': f1}
        present = [k for k in LABELS if per_class[k]['support'] > 0]
        result = {'accuracy': correct / len(rows), 'correct': correct, 'n': len(rows),
                  'macro_f1_present_classes': sum(per_class[k]['f1'] for k in present) / len(present),
                  'per_class': per_class,
                  'confusion': {k: dict(v) for k, v in confusion.items()},
                  'seconds': round(time.monotonic() - t0, 1), 'predictions': predictions}
        report['models'][name] = result
        print(f"RESULT {name}: accuracy={result['accuracy']:.2%} ({correct}/{len(rows)}), "
              f"macro_F1_present={result['macro_f1_present_classes']:.3f}", flush=True)
    output.parent.mkdir(parents=True, exist_ok=True)
    with output.open('x', encoding='utf-8') as f:
        json.dump(report, f, indent=2)
    print('Saved:', output, flush=True)

if __name__ == '__main__':
    main()
