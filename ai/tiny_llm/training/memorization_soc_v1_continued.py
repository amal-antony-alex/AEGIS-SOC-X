"""Isolated eight-example SOC memorization diagnostic."""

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

DATASET = ROOT / (
    "data/processed/soc_training_vnext/"
    "memorization_v1/train_8.jsonl"
)

BASE = ROOT / (
    "ai/tiny_llm/checkpoints/"
    "memorization_v1/final.pt"
)

TOKENIZER = ROOT / (
    "ai/tiny_llm/tokenizer/artifacts/"
    "cyber_bpe/tokenizer.json"
)

OUTPUT = ROOT / (
    "ai/tiny_llm/checkpoints/"
    "memorization_v1_continued"
)

SEED = 20261115
MAX_STEPS = 800
LR = 1e-4
EVAL_INTERVAL = 50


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
    eos = tokenizer.token_to_id.get("<EOS>")

    model.eval()

    with torch.inference_mode():
        for _ in range(max_new_tokens):
            context = generated[:, -model.max_seq_len:]
            logits = model(context)

            next_id = int(
                logits[0, -1].argmax().item()
            )

            if next_id == eos:
                break

            new_ids.append(next_id)

            generated = torch.cat(
                [
                    generated,
                    torch.tensor([[next_id]])
                ],
                dim=1,
            )

    return tokenizer.decode(new_ids)


def main():
    random.seed(SEED)
    torch.manual_seed(SEED)
    torch.set_num_threads(4)

    for path in (DATASET, BASE, TOKENIZER):
        if not path.is_file():
            raise FileNotFoundError(path)

    if OUTPUT.exists():
        raise FileExistsError(
            f"Refusing to overwrite: {OUTPUT}"
        )

    tokenizer = CyberBPETokenizer(TOKENIZER)
    base = torch.load(
        BASE,
        map_location="cpu",
        weights_only=True,
    )

    if tokenizer.vocab_size != base["vocab_size"]:
        raise ValueError("Vocabulary mismatch")

    dataset = SOCInstructionDataset(
        DATASET, tokenizer, 512
    )

    if len(dataset) != 8:
        raise ValueError("Expected exactly 8 examples")

    # Materialize eight small samples once.
    samples = [dataset[i] for i in range(len(dataset))]

    if dataset.truncated_prompts:
        raise ValueError("Unexpected prompt truncation")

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
    model.train()

    criterion = nn.CrossEntropyLoss(ignore_index=-100)

    optimizer = AdamW(
        model.parameters(),
        lr=LR,
        weight_decay=0.0,
    )

    OUTPUT.mkdir(parents=True)

    history = []
    baseline = evaluate(model, dataset, criterion)

    print(f"Baseline training loss: {baseline:.6f}", flush=True)

    for step in range(1, MAX_STEPS + 1):
        model.train()

        item = samples[(step - 1) % len(samples)]

        ids = item["input_ids"].unsqueeze(0)
        labels = item["labels"].unsqueeze(0)

        optimizer.zero_grad(set_to_none=True)

        loss = causal_loss(
            model(ids), labels, criterion
        )

        if not torch.isfinite(loss):
            raise RuntimeError("Non-finite loss")

        loss.backward()

        nn.utils.clip_grad_norm_(
            model.parameters(), 1.0
        )

        optimizer.step()

        if step % EVAL_INTERVAL == 0:
            measured = evaluate(
                model, dataset, criterion
            )

            history.append({
                "step": step,
                "training_loss": measured,
            })

            print(
                f"Step {step}/{MAX_STEPS} "
                f"| training loss={measured:.6f}",
                flush=True,
            )

            if measured < 0.10:
                print(
                    "Memorization threshold reached.",
                    flush=True,
                )
                break

    final_loss = evaluate(model, dataset, criterion)

    checkpoint = {
        "model_state_dict": model.state_dict(),
        "vocab_size": tokenizer.vocab_size,
        "max_seq_len": base["max_seq_len"],
        "base_checkpoint": str(BASE),
        "training_examples": 8,
        "final_training_loss": final_loss,
        "diagnostic_only": True,
    }

    torch.save(checkpoint, OUTPUT / "final.pt")

    rows = dataset.examples
    generations = []

    for i, row in enumerate(rows):
        response = generate(model, tokenizer, row)

        generations.append({
            "category": row["category"],
            "reference": row["output"],
            "generated": response,
        })

        print(
            f"\n=== {row['category']} ===",
            flush=True,
        )
        print("Generated:", response, flush=True)
        print(
            "Reference:",
            row["output"][:250],
            flush=True,
        )

    report = {
        "baseline_training_loss": baseline,
        "final_training_loss": final_loss,
        "steps_completed": step,
        "history": history,
        "generations": generations,
        "diagnostic_only": True,
        "protected_test_evaluated": False,
    }

    (OUTPUT / "report.json").write_text(
        json.dumps(report, indent=2),
        encoding="utf-8",
    )

    print(
        f"\nExperiment complete. Saved: {OUTPUT}",
        flush=True,
    )


if __name__ == "__main__":
    main()
