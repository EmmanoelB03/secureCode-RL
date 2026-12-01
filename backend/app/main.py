import json
from functools import lru_cache

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

from backend.app.agents.qlearning import QLearningAgent
from backend.app.analysis.static import analyze, bandit_scan
from backend.app.datasets.core import ROOT
from backend.app.environment.securecode import SecureCodeEnv, Rewards, STATE_SCHEMA
from backend.app.transformations.general import repair_remaining
from backend.app.transformations.registry import applicable

app = FastAPI(title='SecureCode RL', version='0.1.0')


class CodeRequest(BaseModel):
    code: str = Field(min_length=1, max_length=50000)


def read_json(relative):
    try:
        return json.loads((ROOT / relative).read_text())
    except FileNotFoundError:
        raise HTTPException(503, 'Artefato indisponível. Execute preparação/treinamento/avaliação.')


@lru_cache(maxsize=1)
def policy():
    training = read_json('artifacts/metrics/training.json')
    try:
        return QLearningAgent.load(ROOT / f"artifacts/checkpoints/q-seed-{training['selected_seed']}.npz")
    except (OSError, ValueError, KeyError):
        raise HTTPException(503, 'Política treinada indisponível ou inválida.')


@app.get('/api/v1/health')
def health():
    return {'status': 'ok', 'executes_submitted_code': False}


@app.get('/api/v1/dataset/info')
def dataset_info():
    return read_json('datasets/manifests/dataset.json')


@app.get('/api/v1/dataset/distribution')
def distribution():
    return read_json('datasets/manifests/coverage.json')


@app.post('/api/v1/analyze')
def analyze_code(body: CodeRequest):
    from backend.app.analysis.classifier import classify
    try:
        classification = classify(body.code)
    except (OSError, ValueError, KeyError, ImportError) as exc:
        classification = {'status': 'unavailable', 'label': 'Classificador indisponível', 'notice': str(exc)}
    return {**analyze(body.code), 'classification': classification, 'bandit': bandit_scan(body.code),
            'notice': 'Ausência de alertas não comprova que o código está seguro.'}


@app.post('/api/v1/repair')
def repair(body: CodeRequest):
    agent, meta = policy()
    policy_code, actions, policy_validation, policy_verified = body.code, [], None, False
    # The trained policy only has restricted transformations for the patterns in applicable().
    if applicable(body.code):
        env = SecureCodeEnv([{'code':body.code}], meta['config']['max_steps'], Rewards(**meta['config']['rewards']))
        if env.observation_space.n != agent.q.shape[0] or meta.get('state_schema') != STATE_SCHEMA:
            raise HTTPException(503, 'Política incompatível com o ambiente.')
        state, _ = env.reset(seed=meta['seed'])
        while not env.done:
            state, *_ = env.step_with_qlearning(agent, state)
        policy_code = env.accepted_code
        actions.extend(env.trace)
        policy_validation, policy_verified = env.validation, env.security_verified
    # The tabular policy only knows the OWASP Benchmark shapes; general rules handle the rest.
    final, extra, unfixed, general = repair_remaining(policy_code)
    actions += extra
    final_analysis = analyze(final)
    remaining = final_analysis['alerts']
    fixed = policy_verified or bool(general)
    if final == body.code:
        status = 'unsupported'
    elif fixed and not remaining and not unfixed:
        status = 'validated'
    elif fixed:
        status = 'partial'
    else:
        status = 'unverified'
    return dict(original=body.code, modified=final, changed=final != body.code, status=status,
                syntax_valid=final_analysis['syntax_valid'],
                validation=policy_validation or (general[-1] if general else None),
                general_validations=general, unfixed=unfixed,
                actions=actions, seed=meta['seed'], alerts=remaining,
                notice='Validação AST restrita às expressões alteradas (o restante do código é idêntico). '
                       'Cookies Secure exigem HTTPS. Equivalência funcional não verificada; revisão humana necessária.')


@app.get('/api/v1/model/info')
def model_info():
    _, meta = policy()
    return meta


@app.get('/api/v1/model/metrics')
def metrics():
    return dict(training=read_json('artifacts/metrics/training.json'),
                evaluation=read_json('artifacts/metrics/test.json'),
                curves=read_json('artifacts/metrics/curves.json'),
                cross_validation=read_json('artifacts/metrics/cross_validation.json'))


@app.get('/api/v1/model/metrics/current')
def current_metrics():
    return read_json('artifacts/metrics/dashboard-current.json')


@app.get('/api/v1/model/metrics/{run}')
def run_metrics(run: str):
    """Earlier Q-Learning runs kept for comparison: v2 (available actions) and the original."""
    if run not in ('v2', 'original'):
        raise HTTPException(404, 'Execução não encontrada.')
    return read_json(f'artifacts/metrics/dashboard-{run}.json')


@app.get('/api/v1/model/comparison')
def model_comparison():
    """All classifier families, word TF-IDF versus sink features, under one protocol."""
    return read_json('artifacts/supervised/model_comparison.json')


@app.get('/api/v1/model/supervised')
def supervised_metrics():
    """Out-of-fold file classification results: linear families, baselines and the post-hoc MLP run."""
    linear = read_json('artifacts/supervised/evaluation.json')
    rows = [dict(r, seed=linear['seed']) for r in linear['summary']]
    folds = [{k: v for k, v in f.items() if k != 'predictions'} for f in linear['folds'] if 'selection' in f]
    mlp = None
    try:
        mlp = json.loads((ROOT / 'artifacts/supervised/mlp.json').read_text())
    except FileNotFoundError:
        pass
    if mlp:
        rows += mlp['summary']
        folds += [{k: v for k, v in f.items() if k != 'predictions'} for f in mlp['folds']]
        mlp = {k: mlp[k] for k in ('seeds', 'grid', 'note', 'post_hoc', 'across_seeds')}
    return dict(examples=sum(rows[0]['metrics']['confusion'].values()), folds=4, seed=linear['seed'],
                summary=rows, fold_selection=folds, mlp=mlp)


@app.get('/api/v1/experiments')
def experiments():
    return [{k:v for k,v in e.items() if k != 'episodes'} for e in read_json('artifacts/metrics/test.json')['experiments']]


@app.get('/api/v1/experiments/repair-priority')
@lru_cache(maxsize=1)
def repair_priority_experiment():
    from training.repair_priority import run_experiment

    return run_experiment(include_replays=True)


@app.get('/api/v1/experiments/multi-repair')
def multi_repair_experiment():
    return read_json('artifacts/metrics/multi_repair.json')


@app.get('/api/v1/experiments/{experiment_id}')
def experiment(experiment_id: str):
    for e in read_json('artifacts/metrics/test.json')['experiments']:
        if e['id'] == experiment_id:
            return e
    raise HTTPException(404, 'Experimento não encontrado.')
