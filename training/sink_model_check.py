"""Overfitting check for the sink-feature classifier versus the word TF-IDF model.

1. Grouped 4-fold CV on OWASP (same folds as the original experiment): train,
   validation and test F1 per fold.  C is chosen on validation only.
2. Learning curve: train/validation F1 as the training fraction grows.
3. Frozen transfer: model refit on OWASP train+validation, applied unchanged
   to OWASP test, CodeDNA, CyberNative and PyVul (CWE-78/89).

The external sources were inspected in earlier experiments and the sink
vocabulary encodes general knowledge of SQL/command/eval sinks, so external
numbers are post-hoc evidence, not an independent confirmation.
"""
import json
import statistics
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics import f1_score
from sklearn.pipeline import Pipeline
from sklearn.svm import LinearSVC

from backend.app.datasets.core import ROOT, load_split, write_json
from training.abstract_features import sink_tokens
from training.abstract_probe import codedna, cybernative, owasp, pyvul
from training.supervised import cleaned_source, groups_for_cv, metrics


def sink_text(code):
    return ' '.join(sink_tokens(code))


def word_text(code):
    try:
        return cleaned_source(code)[0]
    except ValueError:
        return None


def sink_model(c):
    return Pipeline([('tfidf', TfidfVectorizer(token_pattern=r'\S+', lowercase=False, sublinear_tf=True)),
                     ('clf', LinearSVC(C=c, class_weight='balanced', random_state=42))])


def word_model(c):
    return Pipeline([('tfidf', TfidfVectorizer(token_pattern=r'(?u)\b\w+\b|[^\w\s]', ngram_range=(1, 2),
                                               max_features=50000, sublinear_tf=True)),
                     ('clf', LinearSVC(C=c, class_weight='balanced', random_state=42))])


FAMILIES = {'word_tfidf': (word_text, word_model), 'sink_features': (sink_text, sink_model)}
C_GRID = (.1, 1., 10.)


def f1(model, x, y):
    return float(f1_score(y, model.predict(x), zero_division=0))


def grouped_cv(rows):
    byid = {r['id']: r for r in rows}
    out = {}
    for family, (to_text, factory) in FAMILIES.items():
        text = {r['id']: to_text(r['code']) for r in rows}
        folds = []
        for fold in groups_for_cv(rows):
            part = {p: [byid[i] for i in fold[p]['ids']] for p in ('train', 'validation', 'test')}
            x = {p: [text[r['id']] for r in v] for p, v in part.items()}
            y = {p: [int(r['vulnerable']) for r in v] for p, v in part.items()}
            trials = []
            for c in C_GRID:
                m = factory(c).fit(x['train'], y['train'])
                trials.append((f1_score(y['validation'], m.predict(x['validation']), average='macro'), c,
                               f1(m, x['train'], y['train']), f1(m, x['validation'], y['validation'])))
            _, c, tr, va = max(trials)
            final = factory(c).fit(x['train'] + x['validation'], y['train'] + y['validation'])
            folds.append(dict(fold=fold['fold'], C=c, train_f1=tr, validation_f1=va,
                              test_f1=f1(final, x['test'], y['test']),
                              test=metrics(y['test'], final.predict(x['test']))))
        out[family] = dict(folds=folds, **{f'mean_{k}': statistics.mean(f[k] for f in folds)
                                           for k in ('train_f1', 'validation_f1', 'test_f1')})
        out[family]['mean_gap_train_validation'] = out[family]['mean_train_f1'] - out[family]['mean_validation_f1']
    return out


def learning_curve(train, validation, c):
    out = {}
    rng = np.random.default_rng(42)
    order = rng.permutation(len(train))
    for family, (to_text, factory) in FAMILIES.items():
        xv = [to_text(r['code']) for r in validation]
        yv = [int(r['vulnerable']) for r in validation]
        points = []
        for fraction in (.2, .4, .6, .8, 1.):
            subset = [train[i] for i in order[:max(20, int(fraction * len(train)))]]
            x = [to_text(r['code']) for r in subset]
            y = [int(r['vulnerable']) for r in subset]
            if len(set(y)) < 2:
                continue
            m = factory(c[family]).fit(x, y)
            points.append(dict(fraction=fraction, n=len(subset), train_f1=f1(m, x, y), validation_f1=f1(m, xv, yv)))
        out[family] = points
    return out


def transfer(c):
    fit_rows = owasp('train') + owasp('validation')
    sets = {'owasp_test': owasp('test'), 'codedna': codedna(), 'cybernative': cybernative(),
            'pyvul_cwe78_89': pyvul('train') + pyvul('validation') + pyvul('test')}
    out = {}
    for family, (to_text, factory) in FAMILIES.items():
        model = factory(c[family]).fit([to_text(r[1]) for r in fit_rows], [r[2] for r in fit_rows])
        out[family] = {}
        for name, rows in sets.items():
            usable = [(to_text(r[1]), r[2]) for r in rows]
            usable = [u for u in usable if u[0] is not None]
            m = metrics([u[1] for u in usable], model.predict([u[0] for u in usable]))
            out[family][name] = dict(evaluated=f'{len(usable)}/{len(rows)}', **m)
    return out


def main():
    rows = load_split('all')
    cv = grouped_cv(rows)
    chosen = {family: statistics.mode(f['C'] for f in cv[family]['folds']) for family in FAMILIES}
    curve = learning_curve(load_split('train'), load_split('validation'), chosen)
    external = transfer(chosen)
    report = dict(protocol=__doc__.strip(), chosen_C=chosen, grouped_cv=cv, learning_curve=curve,
                  transfer=external)
    write_json(ROOT / 'artifacts/supervised/sink_model_check.json', report)
    for family in FAMILIES:
        r = cv[family]
        print(f"\n### {family} (C={chosen[family]})")
        print(f"CV agrupada: treino {r['mean_train_f1']:.3f} | validação {r['mean_validation_f1']:.3f} | "
              f"teste {r['mean_test_f1']:.3f} | gap treino-val {r['mean_gap_train_validation']:+.3f}")
        print('curva:', ' '.join(f"{p['n']}:{p['train_f1']:.2f}/{p['validation_f1']:.2f}" for p in curve[family]))
        for name, m in external[family].items():
            c = m['confusion']
            print(f"  {name:16s} n={m['evaluated']:7s} F1={m['f1_positive']:.3f} TP={c['tp']} FN={c['fn']} FP={c['fp']} TN={c['tn']}")


if __name__ == '__main__':
    main()
