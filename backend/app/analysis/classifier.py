"""Load only the locally generated classifier artifact; never accept uploaded models."""
import json
from functools import lru_cache
import joblib
import sklearn
from backend.app.datasets.core import ROOT, digest
from training.abstract_features import sink_tokens

UNINFORMATIVE = {'NOSINK', 'NOPARSE'}


@lru_cache(maxsize=1)
def load_model():
    folder = ROOT / 'artifacts/supervised'
    meta = json.loads((folder / 'model.json').read_text())
    if meta.get('representation') != 'sink_features':
        raise ValueError('Modelo incompatível; execute training/fit_supervised.py')
    if (meta['sklearn'] != sklearn.__version__
            or meta['preprocessing_sha256'] != digest((ROOT / 'training/supervised.py').read_bytes())
            or meta['features_sha256'] != digest((ROOT / 'training/abstract_features.py').read_bytes())):
        raise ValueError('Modelo incompatível; execute training/fit_supervised.py')
    if meta['model_sha256'] != digest((folder / 'model.joblib').read_bytes()):
        raise ValueError('Integridade do modelo inválida')
    return joblib.load(folder / 'model.joblib'), meta


def classify(code):
    model, meta = load_model()
    if not code.strip():
        return dict(status='unsupported', label='Entrada sem tokens de código', version=meta['version'])
    tokens = sink_tokens(code)
    evidence = sorted({t for t in tokens if t not in UNINFORMATIVE})
    if not evidence:
        return dict(status='inconclusive', label='Análise inconclusiva: nenhum ponto sensível conhecido',
                    version=meta['version'], model='atributos de sink',
                    notice=('O modelo só decide quando encontra SQL, comandos, eval/exec, aleatoriedade ou '
                            'cookies. Ausência desses pontos não comprova que o código é seguro.'))
    positive = bool(model.predict([' '.join(tokens)])[0])
    notice = 'Classificação experimental do arquivo pelo formato dos pontos sensíveis; não comprova segurança.'
    if 'NOPARSE' in tokens:
        notice += ' Sintaxe não suportada pelo parser: atributos extraídos por padrões textuais.'
    return dict(status='completed', positive=positive,
                label='Possível vulnerabilidade' if positive else 'Não identificada pelo modelo',
                version=meta['version'], model='LinearSVC (atributos de sink)', evidence=evidence,
                notice=notice)
