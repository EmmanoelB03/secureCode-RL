"""Files with several vulnerabilities in the main environment.

OWASP files need at most one repair, so on the corpus the policy can only tie
with the rule baseline.  Here two or three treatable vulnerable OWASP files of
different repair types are concatenated into one file (train cases only from
the train split, evaluation cases only from validation + test).  The policy
must chain propose → validate for every repair inside the 6-step budget.

Compared policies: Q-Learning trained only on single-repair OWASP files,
Q-Learning trained on singles + multi-repair train files, the rule baseline
and the random baseline.
"""
import itertools
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import numpy as np
import yaml

from backend.app.datasets.core import ROOT, load_split, write_json
from backend.app.environment.securecode import SecureCodeEnv, Rewards
from backend.app.transformations.registry import applicable
from training.baselines import RandomAgent, RuleBasedAgent
from training.evaluate import rollout
from training.fit import fit


def treatable(records):
    """Vulnerable files with exactly one applicable repair, grouped by that repair."""
    groups = {}
    for r in records:
        actions = applicable(r['code'])
        if r['vulnerable'] and len(actions) == 1:
            groups.setdefault(actions[0], []).append(r)
    return groups


def combine(records, sizes, per_combo, seed):
    groups = treatable(records)
    rng = np.random.default_rng(seed)
    cases = []
    for size in sizes:
        for combo in itertools.combinations(sorted(groups), size):
            for k in range(per_combo):
                parts = [groups[a][rng.integers(len(groups[a]))] for a in combo]
                code = '\n\n'.join(p['code'] for p in parts)
                if len(applicable(code)) != size:
                    continue
                cases.append(dict(id=f"multi-{'-'.join(map(str, combo))}-{k}", code=code, vulnerable=True,
                                  cwe=None, repairs=size, parts=[p['id'] for p in parts]))
    return cases


def summarize(episodes):
    n = len(episodes)
    return dict(cases=n,
                fully_treated=sum(e['fully_treated'] for e in episodes),
                fully_treated_rate=sum(e['fully_treated'] for e in episodes) / n,
                validated_repairs=sum(sum(t['outcome'] == 'validated' for t in e['trace']) for e in episodes),
                mean_actions=sum(e['steps'] for e in episodes) / n,
                mean_reward=sum(e['reward'] for e in episodes) / n,
                unseen_state_actions=sum(e['unseen_state_actions'] for e in episodes))


def run():
    config = yaml.safe_load((ROOT / 'training/config.yaml').read_text())
    rewards = Rewards(**config['rewards'])
    singles = load_split('train')
    train_multi = combine(singles, (2, 3), 3, 7)
    test_multi = combine(load_split('validation') + load_split('test'), (2, 3), 3, 11)
    evaluation = {size: [c for c in test_multi if c['repairs'] == size] for size in (2, 3)}
    results = []
    for seed in config['seeds']:
        only_singles, _, env = fit(singles, config, seed)
        with_multi, _, _ = fit(singles + train_multi, config, seed)
        policies = {'q_learning_singles': only_singles, 'q_learning_multi': with_multi,
                    'rule_based': RuleBasedAgent(env.dims), 'random': RandomAgent(seed)}
        for name, agent in policies.items():
            for size, cases in evaluation.items():
                episodes = rollout(agent, cases, config['max_steps'], rewards)
                results.append(dict(seed=seed, policy=name, repairs_per_file=size, **summarize(episodes)))
    report = dict(protocol=__doc__.strip(), train_multi_cases=len(train_multi),
                  evaluation_cases={str(k): len(v) for k, v in evaluation.items()}, results=results)
    write_json(ROOT / 'artifacts/metrics/multi_repair.json', report)
    return report


if __name__ == '__main__':
    report = run()
    print('treino multi:', report['train_multi_cases'], '| avaliação:', report['evaluation_cases'])
    for r in report['results']:
        print(f"seed {r['seed']} {r['policy']:20s} {r['repairs_per_file']} correções/arquivo: "
              f"{r['fully_treated']}/{r['cases']} completos, {r['validated_repairs']} validadas, "
              f"{r['mean_actions']:.2f} ações, recompensa {r['mean_reward']:.2f}, nunca vistos {r['unseen_state_actions']}")
