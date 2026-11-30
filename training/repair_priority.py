"""Compare repair priorities with time to propose and validate only one edit."""

import json

import numpy as np
import yaml
from gymnasium.spaces import Discrete

from backend.app.datasets.core import ROOT
from backend.app.environment.securecode import STOP_ACTION, VALIDATE_ACTION, SecureCodeEnv
from backend.app.transformations.registry import transform
from training.evaluate import rollout
from training.fit import fit


COOKIE_ACTION = 5
RANDOM_BYTES_ACTION = 6
REPAIR_ACTIONS = (COOKIE_ACTION, RANDOM_BYTES_ACTION)
TRAIN_PAIRS = ((1, 2), (2, 1), (2, 3), (3, 2))
UNSEEN_PAIRS = ((1, 3), (3, 1))
MAX_SITES = max(max(pair) for pair in TRAIN_PAIRS + UNSEEN_PAIRS)
VARIANTS_PER_PAIR = 4


def repair_counts(code):
    return tuple(transform(code, action)['changes'] for action in REPAIR_ACTIONS)


class RepairPriorityEnv(SecureCodeEnv):
    """Use counts for the two repair patterns in the synthetic cases."""

    def __init__(self, records, max_steps, rewards):
        super().__init__(records, max_steps, rewards)
        self.dims = (MAX_SITES + 1, MAX_SITES + 1, MAX_SITES + 1, max_steps + 1)
        self.observation_space = Discrete(int(np.prod(self.dims)))

    def features(self):
        pending_sites = 0
        if self.pending:
            pending_sites = transform(self.before_pending, self.pending_action)['changes']
        return (*repair_counts(self.code), pending_sites, self.max_steps - self.steps)

    def step(self, action):
        before = self.validated_changes
        state, reward, terminated, truncated, info = super().step(action)
        validated_sites = self.validated_changes - before
        if validated_sites:
            reward += self.rewards.validated * (validated_sites - 1)
            info.update(reward=reward, validated_sites=validated_sites)
            self.trace[-1].update(info)
        return state, reward, terminated, truncated, info


class PriorityRuleAgent:
    def __init__(self, dims, *, prioritize_count=False):
        self.dims = dims
        self.prioritize_count = prioritize_count

    def act(self, state, deterministic=True):
        cookies, random_bytes, pending_sites, remaining = np.unravel_index(state, self.dims)
        if pending_sites:
            return VALIDATE_ACTION
        if remaining < 2:
            return STOP_ACTION
        choices = [(action, count) for action, count in zip(REPAIR_ACTIONS, (cookies, random_bytes)) if count]
        if not choices:
            return STOP_ACTION
        if self.prioritize_count:
            return max(choices, key=lambda choice: choice[1])[0]
        return choices[0][0]


def make_cases(prefix, pairs):
    records = []
    for cookie_count, random_count in pairs:
        for variant in range(VARIANTS_PER_PAIR):
            name = f'{prefix}_{cookie_count}_{random_count}_{variant}'
            cookie_lines = []
            for i in range(cookie_count):
                cookie_lines.extend([
                    'RESPONSE = make_response(RESPONSE)',
                    f'RESPONSE.set_cookie("{name}_{i}", "preview", secure=False)',
                ])
            random_lines = [f'sample_{i} = random.randbytes(32)' for i in range(random_count)]
            repairs = random_lines + cookie_lines if variant % 2 else cookie_lines + random_lines
            body = ['import random', 'from flask import make_response', *repairs]
            code = f'def {name}(RESPONSE):\n' + ''.join(f'    {line}\n' for line in body)
            records.append(dict(id=name, code=code, vulnerable=True))
    return records


def evaluate_priority(agent, records, env, *, replay_ids=()):
    episodes = rollout(agent, records, env.max_steps, env.rewards, env_type=RepairPriorityEnv)
    limits = [max(repair_counts(record['code'])) for record in records]
    validated = [sum(entry.get('validated_sites', 0) for entry in ep['trace']) for ep in episodes]
    summary = dict(
        cases=len(episodes),
        validated_sites=sum(validated),
        max_validatable_sites=sum(limits),
        optimal_choices=sum(count == limit for count, limit in zip(validated, limits, strict=True)),
        mean_reward=sum(ep['reward'] for ep in episodes) / len(episodes),
        unseen_state_actions=sum(ep['unseen_state_actions'] for ep in episodes),
    )
    if replay_ids:
        summary['replays'] = [
            dict(case_id=ep['id'], validated_sites=count, reward=ep['reward'], trace=ep['trace'],
                 unseen_state_actions=ep['unseen_state_actions'])
            for ep, count in zip(episodes, validated, strict=True) if ep['id'] in replay_ids
        ]
    return summary


def run_experiment(*, include_replays=False):
    config = yaml.safe_load((ROOT / 'training/config.yaml').read_text())
    config['max_steps'] = 2
    training = make_cases('train', TRAIN_PAIRS)
    evaluation = {
        'seen_count_pairs': make_cases('seen', TRAIN_PAIRS),
        'unseen_count_pairs': make_cases('unseen', UNSEEN_PAIRS),
    }
    cases = []
    if include_replays:
        for group, records in evaluation.items():
            for record in records[::VARIANTS_PER_PAIR]:
                cookies, random_bytes = repair_counts(record['code'])
                cases.append(dict(id=record['id'], group=group, code=record['code'],
                                  cookie_sites=cookies, random_byte_sites=random_bytes))
    replay_ids = {case['id'] for case in cases}
    results = []
    for seed in config['seeds']:
        learned, _, env = fit(training, config, seed, env_type=RepairPriorityEnv)
        policies = {
            'q_learning': learned,
            'fixed_order': PriorityRuleAgent(env.dims),
            'largest_repair_first': PriorityRuleAgent(env.dims, prioritize_count=True),
        }
        for group, records in evaluation.items():
            for policy, agent in policies.items():
                metrics = evaluate_priority(agent, records, env, replay_ids=replay_ids)
                results.append(dict(seed=seed, group=group, policy=policy, **metrics))
    report = dict(
        max_steps=config['max_steps'],
        episodes=config['episodes'],
        training_cases=len(training),
        training_count_pairs=TRAIN_PAIRS,
        unseen_count_pairs=UNSEEN_PAIRS,
        results=results,
    )
    if include_replays:
        report['cases'] = cases
    return report


if __name__ == '__main__':
    print(json.dumps(run_experiment(), indent=2))
