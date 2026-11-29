"""Exploratory grouped train/validation/test gap for simple text classifiers.

The existing external folds have already been reported, so these results must
not be used as a fresh independent test or to select a production model.
"""
import json
import platform
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics import f1_score
from sklearn.naive_bayes import ComplementNB
from sklearn.pipeline import Pipeline

from backend.app.datasets.core import ROOT, digest, load_split, write_json
from training.supervised import cleaned_source, groups_for_cv, metrics, pipeline


def nb_pipeline(alpha):
    return Pipeline([
        ('tfidf', TfidfVectorizer(token_pattern=r'(?u)\b\w+\b|[^\w\s]',
                                  ngram_range=(1, 2), max_features=50000,
                                  sublinear_tf=True)),
        ('clf', ComplementNB(alpha=alpha)),
    ])


def candidates():
    # Fixed before running this probe; validation selects only NB's smoothing.
    return {
        'deployed_linearsvc': [('C=1, balanced', lambda: pipeline('linearsvc', 1, 'balanced'))],
        'strong_regularization': [('C=0.1, balanced', lambda: pipeline('linearsvc', .1, 'balanced'))],
        'complement_nb': [(f'alpha={a}', lambda a=a: nb_pipeline(a)) for a in (.1, 1., 10.)],
    }


def main():
    reference = json.loads((ROOT / 'artifacts/supervised/evaluation.json').read_text())
    assert digest((ROOT / 'datasets/processed/all.json').read_bytes()) == reference['dataset_sha256'], (
        'Processed dataset differs from the original supervised experiment')
    assert digest((ROOT / 'datasets/manifests/folds.json').read_bytes()) == reference['group_manifest_sha256'], (
        'Grouped folds differ from the original supervised experiment')
    rows = load_split('all')
    folds = groups_for_cv(rows)
    byid = {r['id']: r for r in rows}
    texts = {r['id']: cleaned_source(r['code'])[0] for r in rows}
    result = []
    for fold in folds:
        parts = {part: [byid[i] for i in fold[part]['ids']]
                 for part in ('train', 'validation', 'test')}
        hashes = {part: {digest(texts[r['id']].encode()) for r in items}
                  for part, items in parts.items()}
        assert all(not hashes[a] & hashes[b] for a, b in
                   (('train', 'validation'), ('train', 'test'), ('validation', 'test')))
        x = {part: [texts[r['id']] for r in items] for part, items in parts.items()}
        y = {part: [int(r['vulnerable']) for r in items] for part, items in parts.items()}
        for family, options in candidates().items():
            trials = []
            for name, factory in options:
                model = factory().fit(x['train'], y['train'])
                train_pred = model.predict(x['train'])
                val_pred = model.predict(x['validation'])
                trials.append((f1_score(y['validation'], val_pred, average='macro', zero_division=0),
                               name, factory, metrics(y['train'], train_pred),
                               metrics(y['validation'], val_pred)))
            best = max(trials, key=lambda t: t[0])
            # Same selection protocol as the original experiment: refit on train+validation.
            final = best[2]().fit(x['train'] + x['validation'], y['train'] + y['validation'])
            test_pred = final.predict(x['test'])
            result.append({
                'fold': fold['fold'], 'family': family, 'selected': best[1],
                'train': best[3], 'validation': best[4],
                'test': metrics(y['test'], test_pred),
                'test_predictions': [dict(id=r['id'], y=int(r['vulnerable']), pred=int(p),
                                          cwe=r['cwe']) for r, p in zip(parts['test'], test_pred)],
            })
    summary = {}
    for family in candidates():
        subset = [entry for entry in result if entry['family'] == family]
        preds = [p for entry in subset for p in entry['test_predictions']]
        assert len(preds) == len(rows) == len({p['id'] for p in preds})
        summary[family] = {
            'mean_train_f1': sum(e['train']['f1_positive'] for e in subset) / len(subset),
            'mean_validation_f1': sum(e['validation']['f1_positive'] for e in subset) / len(subset),
            'mean_test_f1': sum(e['test']['f1_positive'] for e in subset) / len(subset),
            'pooled_test': metrics([p['y'] for p in preds], [p['pred'] for p in preds]),
        }
    report = {
        'exploratory': True, 'post_hoc': True,
        'note': 'Existing test folds were already inspected; no production selection from this probe.',
        'dataset_sha256': digest((ROOT / 'datasets/processed/all.json').read_bytes()),
        'fold_manifest_sha256': digest((ROOT / 'datasets/manifests/folds.json').read_bytes()),
        'python': platform.python_version(), 'sklearn': __import__('sklearn').__version__,
        'folds': result, 'summary': summary,
    }
    write_json(ROOT / 'artifacts/supervised/overfitting_probe.json', report)
    print(json.dumps(summary, indent=2))


if __name__ == '__main__':
    main()
