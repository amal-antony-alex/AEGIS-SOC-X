"""Read-only qualitative smoke test for AEGIS SOC-X approved pilot V1."""
from pathlib import Path
import argparse
import json
import torch

from ai.tiny_llm.model.tiny_llm_small import TinyLLMSmall
from ai.tiny_llm.tokenizer.cyber_bpe_tokenizer import CyberBPETokenizer

ROOT = Path.cwd()
DEFAULT_CHECKPOINT = ROOT / 'ai/tiny_llm/checkpoints/soc_approved_pilot_v1/best_validation.pt'
TOKENIZER_PATH = ROOT / 'ai/tiny_llm/tokenizer/artifacts/cyber_bpe/tokenizer.json'

SCENARIOS = [
    ('ssh_failed_login', 'Analyze the alert. Separate observations from conclusions and recommend a next step.',
     'Host: WEB-04\nEvent: One failed SSH login for nonexistent user backup from 192.0.2.25 at 10:32 UTC.\nNo earlier attempts or successful logins are included.'),
    ('powershell_uncertainty', 'Assess the evidence, uncertainty, and next investigation steps.',
     'Host: WS-12\nEvent: powershell.exe launched by an interactive user.\nCommand line, script content, signer, and parent process are unavailable.'),
    ('possible_scan', 'Assess the alert and recommend triage with evidence-based reasoning.',
     'Source: 198.51.100.18\nDestination: 203.0.113.10\nObservation: 35 failed TCP connection attempts to 20 destination ports within 60 seconds.\nNo asset context or approved scanning schedule is provided.'),
    ('ioc_reputation', 'Distinguish observed indicator, reputation evidence, and conclusions.',
     'Host: WS-07\nObserved DNS query: example.invalid\nThreat intelligence: not checked.\nNo process or network connection context is available.'),
]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--checkpoint', type=Path, default=DEFAULT_CHECKPOINT)
    parser.add_argument('--max-new-tokens', type=int, default=120)
    parser.add_argument('--output', type=Path, default=ROOT / 'data/processed/soc_training_vnext/soc_approved_pilot_v1_smoke.json')
    args = parser.parse_args()
    if not 1 <= args.max_new_tokens <= 256:
        parser.error('--max-new-tokens must be between 1 and 256')
    if args.output.exists():
        parser.error(f'Refusing to overwrite existing output: {args.output}')
    if not args.checkpoint.is_file() or not TOKENIZER_PATH.is_file():
        parser.error('Checkpoint or tokenizer not found')

    device = torch.device('cpu')
    tokenizer = CyberBPETokenizer(TOKENIZER_PATH)
    ckpt = torch.load(args.checkpoint, map_location='cpu', weights_only=True)
    if tokenizer.vocab_size != ckpt['vocab_size']:
        raise ValueError('Checkpoint/tokenizer vocabulary mismatch')
    model = TinyLLMSmall(vocab_size=ckpt['vocab_size'], embed_dim=128, num_layers=2,
                         num_heads=4, ff_dim=512, max_seq_len=ckpt['max_seq_len'], dropout=0.1)
    model.load_state_dict(ckpt['model_state_dict'])
    model.to(device).eval()
    eos = tokenizer.token_to_id.get('<EOS>')
    results = []
    print(f'Device: {device}; checkpoint: {args.checkpoint}', flush=True)
    for name, instruction, evidence in SCENARIOS:
        prompt = f'Instruction:\n{instruction}\n\nInput:\n{evidence}\n\nResponse:\n'
        prompt_ids = tokenizer.encode(prompt, add_bos=True, add_eos=False)
        if len(prompt_ids) >= model.max_seq_len:
            raise ValueError(f'Prompt exceeds context window: {name}')
        generated = torch.tensor([prompt_ids], dtype=torch.long, device=device)
        new_ids = []
        with torch.inference_mode():
            for _ in range(args.max_new_tokens):
                logits = model(generated[:, -model.max_seq_len:])
                next_id = int(logits[0, -1].argmax().item())
                if next_id == eos:
                    break
                new_ids.append(next_id)
                generated = torch.cat((generated, torch.tensor([[next_id]], device=device)), dim=1)
        response = tokenizer.decode(new_ids)
        print(f'\n=== {name} ===\n{response}\n', flush=True)
        results.append({'scenario': name, 'prompt': prompt, 'generated_response': response,
                        'generated_tokens': len(new_ids)})
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps({'checkpoint': str(args.checkpoint), 'results': results}, indent=2), encoding='utf-8')
    print(f'Saved: {args.output}', flush=True)

if __name__ == '__main__':
    main()
