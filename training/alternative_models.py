"""Exploratory retraining of small model families on OWASP + PyVul.

Selection uses OWASP and PyVul validation only. Previously inspected test
sources are reported afterward; they cannot confirm independent generalization.
"""
import json
import platform
import subprocess
import sys
import time
import warnings
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import joblib
from sklearn.exceptions import ConvergenceWarning
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import SGDClassifier
from sklearn.naive_bayes import ComplementNB
from sklearn.neural_network import MLPClassifier
from sklearn.pipeline import Pipeline
from sklearn.svm import SVC

from backend.app.datasets.core import ROOT, digest, write_json
from training.cybernative_probe import COMMIT as CYBER_COMMIT, SOURCE as CYBER_SOURCE, code_only
from training.mixed_probe import CODEDNA, PYVUL, codedna, pyvul
from training.supervised import cleaned_source, metrics
from training.weighted_probe import original


def text_features(limit=50000):
    return TfidfVectorizer(token_pattern=r'(?u)\b\w+\b|[^\w\s]',
                           ngram_range=(1, 2), max_features=limit, sublinear_tf=True)


GRID = {
    'mlp': [
        {'hidden': 32, 'alpha': .01},
        {'hidden': 64, 'alpha': 1.},
    ],
    'rbf_svm': [{'C': 1.}, {'C': 3.}],
    'sgd_elastic': [{'alpha': 1e-4}, {'alpha': 1e-3}],
    'complement_nb': [{'alpha': .1}, {'alpha': 1.}],
}


def build(family, settings):
    if family == 'mlp':
        clf = MLPClassifier(hidden_layer_sizes=(settings['hidden'],), alpha=settings['alpha'],
                            max_iter=160, n_iter_no_change=15, tol=1e-3, random_state=42)
        vectorizer = text_features(3000)
    elif family == 'rbf_svm':
        clf = SVC(C=settings['C'], kernel='rbf', gamma='scale', class_weight='balanced')
        vectorizer = text_features()
    elif family == 'sgd_elastic':
        clf = SGDClassifier(loss='log_loss', penalty='elasticnet', l1_ratio=.15,
                            alpha=settings['alpha'], class_weight='balanced',
                            max_iter=2000, random_state=42)
        vectorizer = text_features()
    elif family == 'complement_nb':
        clf = ComplementNB(alpha=settings['alpha'])
        vectorizer = text_features()
    else:
        raise ValueError(f'unknown model family: {family}')
    return Pipeline([('tfidf', vectorizer), ('clf', clf)])


def fit(model, rows):
    start = time.perf_counter()
    with warnings.catch_warnings(record=True) as seen:
        warnings.simplefilter('always', ConvergenceWarning)
        model.fit([r[1] for r in rows], [r[2] for r in rows])
    return {'seconds': time.perf_counter() - start,
            'convergence_warning': any(issubclass(w.category, ConvergenceWarning) for w in seen)}


def evaluate(model, rows):
    pred = model.predict([r[1] for r in rows])
    return {'metrics': metrics([r[2] for r in rows], pred),
            'predictions': [{'id': r[0], 'y': r[2], 'pred': int(p), 'group': r[3]}
                            for r, p in zip(rows, pred)]}


def cybernative():
    rows = []
    for line in (CYBER_SOURCE / 'data/pairs.jsonl').read_text().splitlines():
        item = json.loads(line)
        if item['lang'] == 'python' and item['cwe'] in {'CWE-78', 'CWE-89'}:
            for side, label in (('rejected', 1), ('chosen', 0)):
                rows.append((item['id'] + '/' + side, cleaned_source(code_only(item[side]))[0],
                             label, item['shape']))
    assert len(rows) == 90
    return rows


def main():
    commits = {
        'PyVul': subprocess.check_output(['git', '-C', str(PYVUL.parents[1]), 'rev-parse', 'HEAD'], text=True).strip(),
        'CodeDNA': subprocess.check_output(['git', '-C', str(CODEDNA.parents[1]), 'rev-parse', 'HEAD'], text=True).strip(),
        'CyberNative': subprocess.check_output(['git', '-C', str(CYBER_SOURCE), 'rev-parse', 'HEAD'], text=True).strip(),
    }
    assert commits == {'PyVul': 'd62d9fa7297a1e300675a597cf69e625ca242ee2',
                       'CodeDNA': '1340dfb3f083a964aff2a613de6bfe0f7514c3d1',
                       'CyberNative': CYBER_COMMIT}
    ow_train, ow_val, ow_test = (original(s) for s in ('train', 'validation', 'test'))
    py_train, py_val, py_test = (pyvul(s) for s in ('train', 'validation', 'test'))
    assert not {r[3] for r in py_train} & {r[3] for r in py_val + py_test}
    train, validation = ow_train + py_train, {'OWASP': ow_val, 'PyVul': py_val}
    test = {'OWASP': ow_test, 'PyVul': py_test, 'CodeDNA': codedna(), 'CyberNative': cybernative()}
    destination = ROOT / 'artifacts/supervised/alternatives'
    destination.mkdir(parents=True, exist_ok=True)
    families = []
    for family, settings_list in GRID.items():
        trials = []
        for settings in settings_list:
            model = build(family, settings)
            timing = fit(model, train)
            training = evaluate(model, train)['metrics']
            measures = {name: evaluate(model, rows)['metrics'] for name, rows in validation.items()}
            selection = min(v['macro_f1'] for v in measures.values())
            trials.append({'settings': settings, 'fit': timing, 'train': training,
                           'validation': measures, 'selection_score': selection})
        best = max(trials, key=lambda t: (t['selection_score'],
                                          sum(v['macro_f1'] for v in t['validation'].values())))
        model = build(family, best['settings'])
        final_fit = fit(model, train + ow_val + py_val)
        path = destination / (family + '.joblib')
        joblib.dump(model, path)
        result = {'family': family, 'trials': trials, 'selected': best['settings'],
                  'refit': final_fit, 'artifact': str(path.relative_to(ROOT)),
                  'artifact_sha256': digest(path.read_bytes()),
                  'test': {name: evaluate(model, rows) for name, rows in test.items()}}
        families.append(result)
        print(f'{family}: ' + ', '.join(f"{name} F1={v['metrics']['f1_positive']:.3f} "
                                       f"FP={v['metrics']['confusion']['fp']}"
                                       for name, v in result['test'].items()), flush=True)
    report = {'exploratory': True, 'post_hoc': True,
              'note': 'External test sets had been inspected before model families were selected.',
              'python': platform.python_version(), 'sklearn': __import__('sklearn').__version__,
              'seed': 42, 'grid': GRID, 'dataset_commits': commits,
              'owasp_sha256': digest((ROOT / 'datasets/processed/all.json').read_bytes()),
              'counts': {'train': len(train), 'validation_owasp': len(ow_val),
                         'validation_pyvul': len(py_val),
                         'test': {k: len(v) for k, v in test.items()}},
              'selection': 'maximize minimum macro-F1 over OWASP and PyVul validation per family',
              'families': families}
    write_json(ROOT / 'artifacts/supervised/alternative_models.json', report)


if __name__ == '__main__':
    main()
