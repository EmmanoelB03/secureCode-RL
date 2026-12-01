import json

import numpy as np

from backend.app.agents.linear_q import LinearQAgent
from backend.app.datasets.core import ROOT
from backend.app.environment.securecode import SecureCodeEnv, STATE_SCHEMA
from backend.app.transformations.registry import applicable, transform
from backend.app.validation.checks import validate

SHELL = '''from flask import request

def init(app):
    def handler():
        bar = request.args.get("x")
        import subprocess
        argStr = "sh -c "
        argStr += f"echo {bar}"
        proc = subprocess.run(argStr, shell=True, capture_output=True)
        return proc
'''

ARGV = '''from flask import request

def init(app):
    def handler():
        bar = request.args.get("x")
        import subprocess
        argList = []
        argList.append("sh")
        argList.append("-c")
        argList.append(f"echo {bar}")
        return subprocess.run(argList, capture_output=True)
'''

EVAL = '''from flask import request

def init(app):
    def handler():
        bar = request.args.get("x")
        try:
            return eval(bar)
        except Exception:
            return ''
'''


def test_command_quoting_is_proposed_and_validated():
    for code in (SHELL, ARGV):
        result = transform(code, 1)
        assert result['status'] == 'proposed'
        assert 'shlex.quote(bar)' in result['code'] and 'import subprocess, shlex' in result['code']
        assert validate(code, result['code'], 1)['security_verified']


def test_command_quoting_refuses_other_shapes():
    assert transform(SHELL.replace('echo {bar}', 'ls {bar}'), 1)['status'] == 'incompatible'
    assert transform(SHELL.replace('import subprocess', 'import subprocess\n        import shlex'), 1)['status'] == 'incompatible'


def test_eval_becomes_literal_eval_with_import():
    result = transform(EVAL, 2)
    assert result['status'] == 'proposed'
    assert 'ast.literal_eval(bar)' in result['code'] and '\nimport ast\n' in result['code']
    assert validate(EVAL, result['code'], 2)['security_verified']
    assert transform(EVAL.replace('eval(bar)', 'exec(bar)'), 2)['status'] == 'incompatible'


def test_tampered_repair_is_rejected():
    result = transform(EVAL, 2)
    tampered = result['code'].replace('return ast.literal_eval(bar)', 'return eval(bar)')
    assert not validate(EVAL, tampered, 2)['security_verified']


def test_state_v3_is_small_and_covers_new_actions():
    env = SecureCodeEnv([{'code': SHELL, 'vulnerable': True}])
    assert STATE_SCHEMA == 3
    assert env.observation_space.n == 32 * 5 * 7 * 2
    env.reset(options={'index': 0})
    assert applicable(SHELL) == (1,) and 1 in env.available_actions()


def test_linear_agent_generalizes_weights_across_states():
    feats = lambda s: np.array([1., s / 10])
    agent = LinearQAgent(11, actions=2, features=feats, n_features=2, alpha=.5, seed=0)
    for _ in range(200):
        for s in (1, 2, 3):
            agent.update(s, 0, s, s, True)
            agent.update(s, 1, 2, s, True)
    # Never trained on state 9, yet action 0 (reward grows with s) is preferred there.
    assert agent.visits[9] == 0
    assert agent.act(9, deterministic=True, available_actions=(0, 1)) == 0


def test_cross_validation_has_no_unseen_states():
    report = json.loads((ROOT / 'artifacts/metrics/cross_validation.json').read_text())
    q = [e for e in report['pooled'] if e['policy'] == 'q_learning']
    assert all(e['metrics']['unseen_state_actions'] == 0 for e in q)
    assert all(e['metrics']['validated'] == e['metrics']['treatable'] == 67 for e in q)
