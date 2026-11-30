import argparse
import json
import platform
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import pandas as pd
import yaml

from backend.app.datasets.core import ROOT, load_split, write_json, digest
from backend.app.environment.securecode import STATE_SCHEMA
from training.evaluate import rollout, summarize
from training.fit import fit


def train(config):
    records = load_split('train')
    validation = load_split('validation')
    manifest = json.loads((ROOT / 'datasets/manifests/dataset.json').read_text())
    summaries = []
    for seed in config['seeds']:
        agent, history, env = fit(records, config, seed)
        metrics = summarize(rollout(agent, validation, config['max_steps'], env.rewards))
        metadata = dict(seed=seed, config=config, episodes=config['episodes'], dataset_commit=manifest['commit'],
                        manifest_sha256=digest((ROOT / 'datasets/manifests/dataset.json').read_bytes()),
                        validation=metrics, python=platform.python_version(), dimensions=list(env.dims),
                        state_schema=STATE_SCHEMA, epsilon_final=agent.epsilon)
        agent.save(ROOT / f'artifacts/checkpoints/q-seed-{seed}.npz', metadata)
        pd.DataFrame(history).to_csv(ROOT / f'artifacts/metrics/history-{seed}.csv', index=False)
        summaries.append(metadata)
        print(f'Seed {seed}: {config["episodes"]} episódios; validação: {metrics["mean_reward"]:.3f}', flush=True)
    # Model chosen only using validation, deterministic lowest seed tie-break.
    selected = max(summaries, key=lambda m: (m['validation']['mean_reward'], -m['seed']))
    write_json(ROOT / 'artifacts/metrics/training.json', dict(runs=summaries, selected_seed=selected['seed']))


if __name__ == '__main__':
    p = argparse.ArgumentParser()
    p.add_argument('--config', type=Path, default=ROOT / 'training/config.yaml')
    args = p.parse_args()
    train(yaml.safe_load(args.config.read_text()))
