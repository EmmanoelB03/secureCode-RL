from fastapi.testclient import TestClient
from backend.app.main import app
from backend.app.datasets.core import load_split

client = TestClient(app)


def test_health_and_input_validation():
    assert client.get('/api/v1/health').json()['executes_submitted_code'] is False
    assert client.post('/api/v1/analyze', json={'code':''}).status_code == 422
    assert client.post('/api/v1/analyze', json={'code':'x'*50001}).status_code == 422
    assert client.post('/api/v1/analyze', json={'code':'def broken('}).json()['syntax_valid'] is False


def test_repair_distinguishes_invalid_syntax_from_code_without_alerts():
    clean = client.post('/api/v1/repair', json={'code': 'value = 1\n'}).json()
    invalid = client.post('/api/v1/repair', json={'code': 'def broken('}).json()

    assert clean['syntax_valid'] is True and invalid['syntax_valid'] is False
    for body in (clean, invalid):
        assert not body['changed'] and not body['actions'] and not body['alerts']


def test_repair_validates_pending_qlearning_edit_before_stopping():
    code = 'import random\nvalue = random.randbytes(32)\n'
    response = client.post('/api/v1/repair', json={'code': code})

    assert response.status_code == 200
    body = response.json()
    assert body['status'] == 'validated'
    assert [(entry['action'], entry['source']) for entry in body['actions']] == [
        ('FIX_RANDOM_BYTES', 'Q-Learning'), ('VALIDATE', 'Q-Learning'), ('STOP', 'regra de parada'),
    ]


def test_priority_experiment_replays_two_action_cases():
    response = client.get('/api/v1/experiments/repair-priority')
    assert response.status_code == 200
    report = response.json()
    assert report['max_steps'] == 2
    seed = report['results'][0]['seed']
    case = next(case for case in report['cases'] if case['id'] == 'unseen_1_3_0')
    assert (case['cookie_sites'], case['random_byte_sites']) == (1, 3)
    replays = {
        row['policy']: next(replay for replay in row['replays'] if replay['case_id'] == case['id'])
        for row in report['results'] if row['group'] == case['group'] and row['seed'] == seed
    }
    assert {policy: replay['validated_sites'] for policy, replay in replays.items()} == {
        'q_learning': 1, 'q_learning_relative': 3, 'linear_q': 3,
        'fixed_order': 1, 'largest_repair_first': 3,
    }
    assert all(len(replay['trace']) == report['max_steps'] for replay in replays.values())
    assert all(replay['trace'][-1]['outcome'] == 'validated' for replay in replays.values())


def test_dashboard_current_metrics_include_retrained_policy():
    response = client.get('/api/v1/model/metrics/current')
    assert response.status_code == 200
    dashboard = response.json()
    cv = dashboard['cross_validation']
    assert len(cv['folds']) == 4 and len(cv['experiments']) == 36
    runs = dashboard['training']['runs']
    assert set(dashboard['curves']) == {str(run['seed']) for run in runs}
    for run in runs:
        rows = {row['policy']: row['metrics'] for row in cv['pooled'] if row['seed'] == run['seed']}
        learned, rules = rows['q_learning'], rows['rule_based']
        assert learned['validated'] == learned['treatable'] == 67
        assert learned['mean_reward'] == rules['mean_reward']
        assert learned['mean_actions'] == rules['mean_actions']
        assert learned['unseen_state_actions'] == 0


def test_dataset_and_trained_api():
    assert client.get('/api/v1/dataset/info').json()['total'] == 1230
    assert client.get('/api/v1/dataset/distribution').json()['89']['transformable'] == 5
    assert client.get('/api/v1/model/info').status_code == 200
    code = next(r['code'] for r in load_split('validation') if r['cwe']==89 and r['vulnerable'])
    response = client.post('/api/v1/repair', json={'code':code})
    assert response.status_code == 200
    assert response.json()['status'] == 'validated'
    assert response.json()['validation']['functional_verified'] is False
    assert client.get('/api/v1/experiments/unknown').status_code == 404
    experiments = client.get('/api/v1/experiments').json()
    assert len(experiments) == 9
    assert client.get('/api/v1/experiments/'+experiments[0]['id']).status_code == 200
    metrics=client.get('/api/v1/model/metrics')
    assert metrics.status_code == 200
    cv=metrics.json()['cross_validation']
    assert cv['examples']==454 and len(cv['folds'])==4
    assert len(cv['experiments'])==36
    for cwe in (614,330):
        from backend.app.transformations.registry import applicable
        code=next(r['code'] for r in load_split('all') if r['cwe']==cwe and applicable(r['code']))
        fixed=client.post('/api/v1/repair',json={'code':code})
        assert fixed.status_code==200 and fixed.json()['status']=='validated'
