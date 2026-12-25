#!/usr/bin/env python3
"""Read-only, CPU-only severity evaluation on protected validation (never test)."""
import argparse, json, re, time
from collections import Counter
from pathlib import Path
import torch
import torch.nn.functional as F

LABELS = ("Critical", "High", "Medium", "Low")
PATTERN = re.compile(r"^\s*Preliminary severity:\s*(Critical|High|Medium|Low)\b", re.I)
CHECKPOINTS = {
    "base_v2_2": "ai/tiny_llm/checkpoints/cyberllm_v2_2_soc_metrics_best.pt",
    "approved_pilot_v1": "ai/tiny_llm/checkpoints/soc_approved_pilot_v1/best_validation.pt",
    "joint_20k": "ai/tiny_llm/checkpoints/all_8_external_joint_cpu_v1/latest.pt",
}
VALIDATION = "data/processed/soc_curated_v3/sft_splits_v2/validation.jsonl"
TOKENIZER = "ai/tiny_llm/tokenizer/artifacts/cyber_bpe/tokenizer.json"

def normalize_label(text):
    m = re.match(r"^\s*(Critical|High|Medium|Low)\b", text, re.I)
    return m.group(1).capitalize() if m else None

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--validation",default=VALIDATION)
    parser.add_argument("--tokenizer",default=TOKENIZER)
    parser.add_argument("--output",default="data/processed/soc_training_vnext/joint_20k_severity_validation_eval.json")
    parser.add_argument("--threads",type=int,default=4)
    parser.add_argument("--max-new-tokens",type=int,default=12)
    args=parser.parse_args()
    from ai.tiny_llm.model.tiny_llm_small import TinyLLMSmall
    from ai.tiny_llm.tokenizer.cyber_bpe_tokenizer import CyberBPETokenizer
    torch.set_num_threads(args.threads)
    tok=CyberBPETokenizer(Path(args.tokenizer))
    rows=[]
    with open(args.validation,encoding="utf-8") as f:
        for line in f:
            if not line.strip(): continue
            r=json.loads(line)
            if r.get("category")!="severity_classification":continue
            m=PATTERN.match(r["output"])
            if not m:
                raise ValueError("Unrecognized reference label for "+str(r.get("scenario_id")))
            rows.append((r,m.group(1).capitalize()))
    if not rows:raise ValueError("No severity rows in protected validation")
    dest=Path(args.output)
    if dest.exists():raise FileExistsError("Refusing to overwrite "+str(dest))
    dest.parent.mkdir(parents=True,exist_ok=True)
    print("Validation-only severity examples:",len(rows),flush=True)
    print("Reference class distribution:",dict(Counter(label for _,label in rows)),flush=True)
    results={"protocol":"greedy_first_label_exact_match","dataset":args.validation,
             "note":"Validation only; not protected test. 38% historical metric may be different task.",
             "n":len(rows),"class_counts":dict(Counter(label for _,label in rows)),"models":{}}
    for name,path in CHECKPOINTS.items():
        ckpt=torch.load(path,map_location="cpu",weights_only=True)
        vocab=int(ckpt["vocab_size"]); context=int(ckpt["max_seq_len"])
        if tok.vocab_size!=vocab:raise ValueError("Tokenizer mismatch "+name)
        model=TinyLLMSmall(vocab_size=vocab,embed_dim=128,num_layers=2,
                           num_heads=4,ff_dim=512,max_seq_len=context,dropout=0.1)
        model.load_state_dict(ckpt["model_state_dict"],strict=True)
        model.eval()
        correct=0; invalid=0; confusion={k:Counter() for k in LABELS}
        examples=[]; t0=time.monotonic()
        with torch.inference_mode():
            for index,(r,gold) in enumerate(rows,1):
                prompt=("Instruction:\n"+r["instruction"]+
                        "\n\nInput:\n"+r["input"]+"\n\nResponse:\n")
                ids=tok.encode(prompt,add_bos=True,add_eos=False)
                if len(ids)>context:
                    # Match original trainer's policy of preserving instruction prefix.
                    intro=tok.encode("Instruction:\n"+r["instruction"]+"\n\nInput:\n",add_bos=True,add_eos=False)
                    event=tok.encode(r["input"]+"\n\nResponse:\n",add_bos=False,add_eos=False)
                    ids=intro[:context] if len(intro)>=context else intro+event[:context-len(intro)]
                new=[]
                for _ in range(args.max_new_tokens):
                    x=torch.tensor([ids[-context:]],dtype=torch.long)
                    logits=model(x)
                    if isinstance(logits,tuple):logits=logits[0]
                    token=int(logits[0,-1].argmax().item())
                    ids.append(token);new.append(token)
                    decoded=tok.decode(new)
                    if normalize_label(decoded) is not None:break
                response=tok.decode(new)
                pred=normalize_label(response)
                correct+=int(pred==gold)
                invalid+=int(pred is None)
                confusion[gold][pred or "INVALID"]+=1
                examples.append({"scenario_id":r.get("scenario_id"),"gold":gold,
                                 "predicted":pred,"generated_prefix":response[:160]})
                if index%10==0 or index==len(rows):
                    print(f"{name}: {index}/{len(rows)}",flush=True)
        n=len(rows)
        per_class={}
        for cls in LABELS:
            tp=confusion[cls][cls]
            support=sum(confusion[cls].values())
            predicted=sum(confusion[true][cls] for true in LABELS)
            precision=tp/predicted if predicted else 0.0
            recall=tp/support if support else None
            f1=(2*precision*recall/(precision+recall)) if recall is not None and precision+recall else 0.0
            per_class[cls]={"support":support,"precision":precision,"recall":recall,"f1":f1}
        result={"accuracy":correct/n,"correct":correct,"invalid":invalid,
                "macro_f1":sum(per_class[k]["f1"] for k in LABELS)/4,
                "per_class":per_class,
                "confusion":{k:dict(v) for k,v in confusion.items()},
                "seconds":round(time.monotonic()-t0,1),"examples":examples}
        results["models"][name]=result
        print(f"RESULT {name}: accuracy={correct/n:.2%} ({correct}/{n}), "
              f"invalid={invalid}, macro_F1={result['macro_f1']:.3f}",flush=True)
    with dest.open("x",encoding="utf-8") as f:
        json.dump(results,f,indent=2)
    print("Saved:",dest,flush=True)

if __name__=="__main__":
    main()
