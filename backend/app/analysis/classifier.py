"""Load only the locally generated classifier artifact; never accept uploaded models."""
import json
from functools import lru_cache
import joblib
import sklearn
from backend.app.datasets.core import ROOT, digest
from backend.app.analysis.static import analyze
from training.supervised import cleaned_source

@lru_cache(maxsize=1)
def load_model():
    folder=ROOT/'artifacts/supervised'
    meta=json.loads((folder/'model.json').read_text())
    if meta['sklearn']!=sklearn.__version__ or meta['preprocessing_sha256']!=digest((ROOT/'training/supervised.py').read_bytes()):
        raise ValueError('Modelo incompatível; execute training/fit_supervised.py')
    if meta['model_sha256']!=digest((folder/'model.joblib').read_bytes()):
        raise ValueError('Integridade do modelo inválida')
    return joblib.load(folder/'model.joblib'),meta

@lru_cache(maxsize=1)
def load_reference(meta_hash):
    folder = ROOT / 'artifacts/supervised/reference.joblib'
    if digest(folder.read_bytes()) != meta_hash:
        raise ValueError('Integridade da referência de treino inválida')
    return joblib.load(folder)

def classify(code):
    model,meta=load_model()
    try:
        text,_=cleaned_source(code)
    except ValueError:
        return dict(status='unsupported', label='Código incompleto ou sintaxe não suportada',
                    version=meta['version'], notice='Não foi possível tokenizar este trecho com segurança.')
    if not text.strip():
        return dict(status='unsupported',label='Entrada sem tokens de código',version=meta['version'])
    vector = model.named_steps['tfidf'].transform([text])
    reference = load_reference(meta['reference_sha256'])
    similarity = float((vector @ reference.T).max())
    if similarity < meta['domain_threshold']:
        alerts = analyze(code)['alerts']
        if alerts:
            return dict(status='completed', positive=True, label='Possível vulnerabilidade (regra AST)',
                        version=meta['version'], model='AST + triagem de domínio',
                        notice='Código distante dos exemplos de treino; a classificação estatística foi substituída por indícios AST. Revisão humana necessária.')
        return dict(status='inconclusive', label='Análise inconclusiva fora do domínio de treino',
                    version=meta['version'], model='AST + triagem de domínio',
                    notice='Nenhuma regra encontrou indícios, mas o modelo não é confiável para este padrão. Revise manualmente.')
    positive=bool(model.named_steps['clf'].predict(vector)[0])
    return dict(status='completed',positive=positive,
        label='Possível vulnerabilidade' if positive else 'Não identificada pelo modelo',
        version=meta['version'],model=meta['selected']['kind'],
        notice='Classificação experimental do arquivo; não localiza falhas nem comprova segurança. Sem validação externa.')
