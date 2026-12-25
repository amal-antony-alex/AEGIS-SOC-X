"""Controlled 64/16 SOC generalization experiment."""

import json
import random
from pathlib import Path

import torch
from torch import nn
from torch.optim import AdamW

from ai.tiny_llm.model.tiny_llm_small import TinyLLMSmall
from ai.tiny_llm.tokenizer.cyber_bpe_tokenizer import CyberBPETokenizer
from ai.tiny_llm.training.finetune_soc_approved_pilot_v1 import (
    SOCInstructionDataset,
    causal_loss,
)

ROOT = Path.cwd()

DATA_DIR = ROOT / (
    "data/processed/soc_training_vnext/generalization_v1"
)

TRAIN_PATH = DATA_DIR / "train_64_no_truncation.jsonl"
DIAG_PATH = DATA_DIR / "diagnostic_16.jsonl"

BASE_PATH = ROOT / (
    "ai/tiny_llm/checkpoints/"
    "cyberllm_v2_2_soc_metrics_best.pt"
)

TOKENIZER_PATH = ROOT / (
    "ai/tiny_llm/tokenizer/artifacts/"
    "cyber_bpe/tokenizer.json"
)

OUTPUT = ROOT / (
    "ai/tiny_llm/checkpoints/generalization_v1"
)

SEED = 20261115
MAX_STEPS = 1600
EVAL_INTERVAL = 100
PATIENCE = 5
LR = 1e-4


def evaluate(model, dataset, criterion):
    model.eval()
    losses = []

    with torch.inference_mode():
        for item in dataset:
            ids = item["input_ids"].unsqueeze(0)
            labels = item["labels"].unsqueeze(0)

            loss = causal_loss(
                model(ids), labels, criterion
            )

            losses.append(float(loss.item()))

    return sum(losses) / len(losses)


def generate(model, tokenizer, row, max_new_tokens=120):
    prompt = (
        "Instruction:\n"
        + row["instruction"]
        + "\n\nInput:\n"
        + row["input"]
        + "\n\nResponse:\n"
    )

    prompt_ids = tokenizer.encode(
        prompt, add_bos=True, add_eos=False
    )

    generated = torch.tensor(
        [prompt_ids], dtype=torch.long
    )

    new_ids = []

    model.eval()

    with torch.inference_mode():
        for _ in range(max_new_tokens):
            context = generated[:, -512:]
            logits = model(context)

            next_id = int(
                logits[0, -1].argmax().item()
            )

            new_ids.append(next_id)

            generated = torch.cat(
                [generated, torch.tensor([[next_id]])],
                dim=1,
            )

    return tokenizer.decode(new_ids)


def save_checkpoint(model, base, path, step, train_loss, diag_loss):
    checkpoint = {
        "model_state_dict": model.state_dict(),
        "vocab_size": base["vocab_size"],
        "max_seq_len": base["max_seq_len"],
        "step": step,
        "training_loss": train_loss,
        "diagnostic_loss": diag_loss,
        "base_checkpoint": str(BASE_PATH),
        "diagnostic_only": True,
        "protected_test_evaluated": False,
    }

    torch.save(checkpoint, path)


def main():
    random.seed(SEED)
    torch.manual_seed(SEED)
    torch.set_num_threads(4)

    for path in (TRAIN_PATH, DIAG_PATH, BASE_PATH, TOKENIZER_PATH):
        if not path.is_file():
            raise FileNotFoundError(path)

    if OUTPUT.exists():
        raise FileExistsError(
            f"Refusing to overwrite: {OUTPUT}"
        )

    tokenizer = CyberBPETokenizer(TOKENIZER_PATH)

    base = torch.load(
        BASE_PATH,
        map_location="cpu",
        weights_only=True,
    )

    if tokenizer.vocab_size != base["vocab_size"]:
        raise ValueError("Tokenizer/checkpoint vocabulary mismatch")

    train_ds = SOCInstructionDataset(
        TRAIN_PATH, tokenizer, 512
    )

    diag_ds = SOCInstructionDataset(
        DIAG_PATH, tokenizer, 512
    )

    if len(train_ds) != 64 or len(diag_ds) != 16:
        raise ValueError("Unexpected dataset sizes")

    train_items = [train_ds[i] for i in range(len(train_ds))]

    if train_ds.truncated_prompts:
        raise ValueError("Training prompt truncation detected")

    model = TinyLLMSmall(
        vocab_size=base["vocab_size"],
        embed_dim=128,
        num_layers=2,
        num_heads=4,
        ff_dim=512,
        max_seq_len=base["max_seq_len"],
        dropout=0.1,
    )

    model.load_state_dict(base["model_state_dict"])

    criterion = nn.CrossEntropyLoss(ignore_index=-100)

    optimizer = AdamW(
        model.parameters(),
        lr=LR,
        weight_decay=0.0,
    )

    OUTPUT.mkdir(parents=True)

    baseline_train = evaluate(model, train_ds, criterion)
    baseline_diag = evaluate(model, diag_ds, criterion)

    print(f"Baseline train loss: {baseline_train:.6f}", flush=True)
    print(f"Baseline diagnostic loss: {baseline_diag:.6f}", flush=True)

    best_diag = baseline_diag
    best_step = 0
    stale = 0
    history = []

    save_checkpoint(
        model, base,
        OUTPUT / "best_diagnostic.pt",
        0, baseline_train, baseline_diag
    )

    order = list(range(len(train_items)))
    random.shuffle(order)

    for step in range(1, MAX_STEPS + 1):
        model.train()

        if (step - 1) % len(order) == 0:
            random.shuffle(order)

        index = order[(step - 1) % len(order)]
        item = train_items[index]

        ids = item["input_ids"].unsqueeze(0)
        labels = item["labels"].unsqueeze(0)

        optimizer.zero_grad(set_to_none=True)

        loss = causal_loss(
            model(ids), labels, criterion
        )

        if not torch.isfinite(loss):
            raise RuntimeError("Non-finite training loss")

        loss.backward()

        nn.utils.clip_grad_norm_(
            model.parameters(), 1.0
        )

        optimizer.step()

        if step % EVAL_INTERVAL == 0:
            train_loss = evaluate(
                model, train_ds, criterion
            )

            diag_loss = evaluate(
                model, diag_ds, criterion
            )

            history.append({
                "step": step,
                "train_loss": train_loss,
                "diagnostic_loss": diag_loss,
            })

            print(
                f"Step {step}/{MAX_STEPS} | "
                f"train={train_loss:.6f} | "
                f"diagnostic={diag_loss:.6f}",
                flush=True,
            )

            if diag_loss < best_diag:
                best_diag = diag_loss
                best_step = step
                stale = 0

                save_checkpoint(
                    model, base,
                    OUTPUT / "best_diagnostic.pt",
                    step, train_loss, diag_loss
                )

                print(
                    "  New best diagnostic checkpoint",
                    flush=True,
                )
            else:
                stale += 1

                print(
                    f"  No improvement ({stale}/{PATIENCE})",
                    flush=True,
                )

            if stale >= PATIENCE:
                print("Early stopping triggered.", flush=True)
                break

    best = torch.load(
        OUTPUT / "best_diagnostic.pt",
        map_location="cpu",
        weights_only=True,
    )

    model.load_state_dict(best["model_state_dict"])

    generations = []

    for row in diag_ds.examples:
        generated = generate(model, tokenizer, row)

        generations.append({
            "category": row["category"],
            "scenario_id": row.get("scenario_id"),
            "reference": row["output"],
            "generated": generated,
        })

    report = {
        "baseline_train_loss": baseline_train,
        "baseline_diagnostic_loss": baseline_diag,
        "best_diagnostic_loss": best_diag,
        "best_step": best_step,
        "history": history,
        "generations": generations,
        "diagnostic_only": True,
        "protected_validation_used": False,
        "protected_test_used": False,
    }

    (OUTPUT / "report.json").write_text(
        json.dumps(report, indent=2),
        encoding="utf-8",
    )

    print("\n=== GENERALIZATION V1 COMPLETE ===")
    print(f"Best step: {best_step}")
    print(f"Best diagnostic loss: {best_diag:.6f}")
    print(f"Saved results: {OUTPUT}")
    print("Protected validation/test: untouched")


if __name__ == "__main__":
    main()
