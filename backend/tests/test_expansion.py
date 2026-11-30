import ast
import csv
import json
import random

import pytest
import yaml

from backend.app.agents.qlearning import QLearningAgent
from backend.app.datasets.core import ROOT, load_split
from backend.app.transformations.registry import transform, applicable
from backend.app.validation.checks import validate
from backend.app.environment.securecode import SecureCodeEnv
from training.cross_validate import check_partitions
from training.fit import fit
from training.evaluate import rollout


def test_original_labels_and_source_preserved():
    repo=ROOT/'datasets/raw/BenchmarkPython'
    labels={r[0]:r for r in csv.reader(l for l in (repo/'expectedresults-0.1.csv').read_text().splitlines() if not l.startswith('#'))}
    records=load_split('all')
    assert len(records)==len({r['id'] for r in records})==454
    for r in records:
        official=labels[r['id']]
        assert r['official_label']==official[2]
        assert r['cwe']==int(official[3])
        assert r['code']==(repo/r['source']).read_text()


@pytest.mark.parametrize('cwe,action,count',[(89,0,5),(614,5,22),(330,6,18)])
def test_real_coverage_and_properties(cwe,action,count):
    eligible=[]
    for r in load_split('all'):
        if r['cwe']!=cwe:
            continue
        result=transform(r['code'],action)
        if result['status']=='proposed':
            eligible.append(r)
            assert r['vulnerable']
            cert=validate(r['code'],result['code'],action)
            assert cert['security_verified'] and not cert['functional_verified']
            assert transform(result['code'],action)['status']=='incompatible'
            assert not validate(r['code'],result['code']+'\nraise RuntimeError()',action)['security_verified']
        if not r['vulnerable']:
            assert result['code']==r['code']
    assert len(eligible)==count


def test_fold_isolation_and_once_only_testing():
    report=json.loads((ROOT/'datasets/manifests/folds.json').read_text())
    check_partitions(report['folds'],load_split('all'))
    assert all(f['test']['treatable']>=9 for f in report['folds'])
    altered=json.loads(json.dumps(report['folds']))
    altered[0]['train']['ids'].append(altered[0]['test']['ids'][0])
    with pytest.raises(AssertionError):
        check_partitions(altered,load_split('all'))


def test_safe_bytes_harness():
    # Trusted stdlib harness only; no benchmark/user code executes.
    value=random.SystemRandom().randbytes(32)
    assert isinstance(value,bytes) and len(value)==32
    assert random.SystemRandom.getrandbits.__module__=='random'


def test_cookie_property_harness():
    # Python's cookie encoder verifies attributes without starting a web app.
    from http.cookies import SimpleCookie
    cookie=SimpleCookie()
    cookie['session']='test'
    cookie['session']['secure']=True
    cookie['session']['httponly']=True
    assert 'Secure' in cookie.output() and 'HttpOnly' in cookie.output()


def test_reject_other_random_contracts():
    for expression in ('random.randbytes(4)','random.getrandbits(32)','random.random()'):
        code=f'import random\nvalue = {expression}\n'
        assert transform(code,6)['status']=='incompatible'
    assert transform('import random\nrandom = attacker\nvalue = random.randbytes(32)',6)['status']=='incompatible'


@pytest.fixture
def repair_snippets():
    cookie = '''from flask import make_response
RESPONSE = ""
RESPONSE = make_response(RESPONSE)
RESPONSE.set_cookie("session", "value", secure=False)
'''
    random_bytes = 'import random\nvalue = random.randbytes(32)\n'
    return cookie, random_bytes


def test_multiple_transformations_validate_separately(repair_snippets):
    code = ''.join(repair_snippets)
    env=SecureCodeEnv([{'code':code,'vulnerable':True}])
    env.reset()
    for action in (5,3,6,3,4):
        env.step(action)
    assert env.security_verified and env.validated_changes==2
    assert not applicable(env.code)


@pytest.mark.parametrize('seed', [42, 43, 44])
@pytest.mark.parametrize('max_steps', [4, 6])
def test_qlearning_learns_to_repair_and_validate_from_scratch(repair_snippets, seed, max_steps, tmp_path):
    cookie, random_bytes = repair_snippets
    training = [
        {'code': cookie, 'vulnerable': True},
        {'code': random_bytes, 'vulnerable': True},
        {'code': cookie + random_bytes, 'vulnerable': True},
        {'code': 'value = 0\n', 'vulnerable': False},
    ]
    # Exercise the same repair patterns on source text withheld from training.
    other_cookie = cookie.replace('"session"', '"preview"')
    other_random_bytes = random_bytes.replace('value =', 'sample =')
    cases = [
        (other_cookie, {'FIX_SECURE_COOKIE'}),
        (other_random_bytes, {'FIX_RANDOM_BYTES'}),
        (other_cookie + other_random_bytes, {'FIX_SECURE_COOKIE', 'FIX_RANDOM_BYTES'}),
        ('value = 1\n', set()),
    ]
    records = [{'code': code, 'vulnerable': bool(fixes)} for code, fixes in cases]
    config = yaml.safe_load((ROOT / 'training/config.yaml').read_text())
    config.update(episodes=1600, max_steps=max_steps)

    agent, _, env = fit(training, config, seed)
    checkpoint = tmp_path / 'trained.npz'
    agent.save(checkpoint, {'seed': seed})
    trained, _ = QLearningAgent.load(checkpoint)
    episodes = rollout(trained, records, max_steps, env.rewards)

    for episode, (_, fixes) in zip(episodes, cases, strict=True):
        trace = episode['trace']
        repair_steps = 2 * len(fixes)
        # Either repair may go first, but each must validate before the next action.
        assert {(entry['action'], entry['outcome'], entry['source']) for entry in trace[:repair_steps:2]} == {
            (fix, 'proposed', 'Q-Learning') for fix in fixes
        }
        assert [(entry['action'], entry['outcome']) for entry in trace[1:repair_steps:2]] == [
            ('VALIDATE', 'validated')
        ] * len(fixes)
        expected_tail = [('STOP', 'regra de parada')] if repair_steps < max_steps else []
        assert [(entry['action'], entry['source']) for entry in trace[repair_steps:]] == expected_tail
        assert episode['fully_treated'] == episode['changed'] == bool(fixes)
        assert not episode['pending']
        assert episode['reward'] == len(fixes) * env.rewards.validated + len(trace) * env.rewards.cost


@pytest.mark.parametrize('code', ['value = 1', 'def broken('])
def test_qlearning_rollout_stops_when_no_repair_is_applicable(code):
    records = [{'code': code}]
    env = SecureCodeEnv(records)
    agent = QLearningAgent(env.observation_space.n)
    episode, = rollout(agent, records)

    assert episode['steps'] == episode['unseen_state_actions'] == 1
    assert episode['reward'] == env.rewards.cost
    assert not episode['changed']
    assert episode['trace'] == [dict(action='STOP', outcome='stopped',
                                     reward=env.rewards.cost, source='regra de parada')]


@pytest.mark.parametrize('max_steps,expected_actions,fully_treated', [
    (3, ['FIX_SECURE_COOKIE', 'VALIDATE', 'STOP'], False),
    (6, ['FIX_SECURE_COOKIE', 'VALIDATE', 'FIX_RANDOM_BYTES', 'VALIDATE', 'STOP'], True),
])
def test_qlearning_uses_applicable_repairs_in_unseen_states(repair_snippets, max_steps, expected_actions, fully_treated):
    records = [{'code': ''.join(repair_snippets), 'vulnerable': True}]
    env = SecureCodeEnv(records, max_steps)
    agent = QLearningAgent(env.observation_space.n)
    episode, = rollout(agent, records, max_steps)

    assert [entry['action'] for entry in episode['trace']] == expected_actions
    assert episode['unseen_state_actions'] == len(expected_actions)
    assert episode['validated'] and not episode['pending']
    assert episode['fully_treated'] is fully_treated


@pytest.mark.parametrize('status,regression', [('unverified', None), ('regression', True)])
def test_rejected_repair_preserves_last_validated_change(repair_snippets, monkeypatch, status, regression):
    env = SecureCodeEnv([{'code': ''.join(repair_snippets)}])
    env.reset()
    env.step(5)
    env.step(3)
    accepted, certificate = env.accepted_code, env.validation
    assert accepted != env.original and certificate['security_verified']

    env.step(6)
    assert env.code != accepted and env.accepted_code == accepted
    monkeypatch.setattr('backend.app.environment.securecode.validate', lambda *_: {
        'status': status, 'regression': regression, 'security_verified': False,
    })
    _, _, _, _, info = env.step(3)

    assert info['outcome'] == status
    assert not env.pending and env.code == env.accepted_code == accepted
    assert env.security_verified and env.validation == certificate
    assert env.validated_changes == 1


def test_expanded_observation_has_no_official_label():
    record=next(r for r in load_split('all') if r['cwe']==330 and applicable(r['code']))
    original=SecureCodeEnv([record])
    altered=SecureCodeEnv([{**record,'vulnerable':False,'id':'other','cwe':1}])
    assert original.reset(seed=42)[0]==altered.reset(seed=42)[0]
