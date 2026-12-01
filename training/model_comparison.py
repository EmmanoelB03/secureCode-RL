"""All tested classifier families under one protocol, for the presentation table.

* Grouped 4-fold CV on the 454 OWASP files (same folds as before): per fold the
  hyperparameter is chosen on validation macro-F1, F1 is reported on train,
  validation and test (test after refit on train + validation).
* Transfer: refit on OWASP train + validation (401 files) with the most chosen
  setting, applied unchanged to CodeDNA (21) and CyberNative (90).
* Inputs: word TF-IDF of the cleaned source (old) and sink features (served).
External sources were inspected earlier: post-hoc evidence only.
"""
import collections
import statistics
import sys
import warnings
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from sklearn.dummy import DummyClassifier
from sklearn.exceptions import ConvergenceWarning
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import f1_score
from sklearn.naive_bayes import ComplementNB
from sklearn.neural_network import MLPClassifier
from sklearn.pipeline import Pipeline
from sklearn.svm import SVC, LinearSVC

from backend.app.analysis.static import analyze
from backend.app.datasets.core import ROOT, load_split, write_json
from training.abstract_probe import codedna, cybernative, owasp
from training.sink_model_check import sink_text, word_text
from training.supervised import groups_for_cv

warnings.simplefilter('ignore', ConvergenceWarning)


def vectorizer(rep):
    if rep == 'sinks':
        return TfidfVectorizer(token_pattern=r'\S+', lowercase=False, sublinear_tf=True)
    return TfidfVectorizer(token_pattern=r'(?u)\b\w+\b|[^\w\s]', ngram_range=(1, 2),
                           max_features=50000, sublinear_tf=True)


FAMILIES = {
    'majority': [lambda: DummyClassifier(strategy='most_frequent')],
    'logistic': [lambda c=c: LogisticRegression(C=c, class_weight='balanced', max_iter=5000) for c in (.1, 1, 10)],
    'linearsvc': [lambda c=c: LinearSVC(C=c, class_weight='balanced', random_state=42) for c in (.1, 1, 10)],
    'mlp': [lambda a=a: MLPClassifier(hidden_layer_sizes=(32,), alpha=a, max_iter=300, random_state=42)
            for a in (1e-4, 1e-2, 1.)],
    'rbf_svm': [lambda c=c: SVC(C=c, kernel='rbf', class_weight='balanced') for c in (1, 3)],
    'complement_nb': [lambda a=a: ComplementNB(alpha=a) for a in (.1, 1.)],
}
TEXT = {'words': word_text, 'sinks': sink_text}


def model(rep, family, k):
    return Pipeline([('tfidf', vectorizer(rep)), ('clf', FAMILIES[family][k]())])


def f1(m, x, y):
    return float(f1_score(y, m.predict(x), zero_division=0))


def main():
    rows = load_split('all')
    byid = {r['id']: r for r in rows}
    folds = groups_for_cv(rows)
    refit = owasp('train') + owasp('validation')
    externals = {'codedna': codedna(), 'cybernative': cybernative()}
    report = {'protocol': __doc__.strip(), 'results': []}
    # AST rules: no training, reported on the same folds for reference.
    ast_test = [f1_score([int(byid[i]['vulnerable']) for i in f['test']['ids']],
                         [int(bool(analyze(byid[i]['code'])['alerts'])) for i in f['test']['ids']]) for f in folds]
    ast_ext = {k: float(f1_score([r[2] for r in v], [int(bool(analyze(r[1])['alerts'])) for r in v]))
               for k, v in externals.items()}
    report['results'].append(dict(representation='-', family='ast_rules', train=None, validation=None,
                                  test=statistics.mean(ast_test), **ast_ext))
    for rep in ('words', 'sinks'):
        text = {r['id']: TEXT[rep](r['code']) for r in rows}
        for family, options in FAMILIES.items():
            per_fold, chosen = [], []
            for f in folds:
                part = {p: [byid[i] for i in f[p]['ids']] for p in ('train', 'validation', 'test')}
                x = {p: [text[r['id']] for r in v] for p, v in part.items()}
                y = {p: [int(r['vulnerable']) for r in v] for p, v in part.items()}
                trials = []
                for k in range(len(options)):
                    m = model(rep, family, k).fit(x['train'], y['train'])
                    trials.append((f1_score(y['validation'], m.predict(x['validation']), average='macro'), -k,
                                   f1(m, x['train'], y['train']), f1(m, x['validation'], y['validation'])))
                _, negk, tr, va = max(trials)
                final = model(rep, family, -negk).fit(x['train'] + x['validation'], y['train'] + y['validation'])
                per_fold.append((tr, va, f1(final, x['test'], y['test'])))
                chosen.append(-negk)
            k = collections.Counter(chosen).most_common(1)[0][0]
            m = model(rep, family, k).fit([TEXT[rep](r[1]) for r in refit], [r[2] for r in refit])
            ext = {}
            for name, data in externals.items():
                usable = [(TEXT[rep](r[1]), r[2]) for r in data]
                usable = [u for u in usable if u[0] is not None]
                ext[name] = f1(m, [u[0] for u in usable], [u[1] for u in usable])
            res = dict(representation=rep, family=family, setting=k,
                       train=statistics.mean(p[0] for p in per_fold),
                       validation=statistics.mean(p[1] for p in per_fold),
                       test=statistics.mean(p[2] for p in per_fold), **ext)
            report['results'].append(res)
            print(f"{rep:6s} {family:14s} treino {res['train']:.3f} val {res['validation']:.3f} "
                  f"teste {res['test']:.3f} | CodeDNA {ext['codedna']:.3f} CyberNative {ext['cybernative']:.3f}",
                  flush=True)
    write_json(ROOT / 'artifacts/supervised/model_comparison.json', report)
    a = report['results'][0]
    print(f"AST rules  teste {a['test']:.3f} | CodeDNA {a['codedna']:.3f} CyberNative {a['cybernative']:.3f}")


if __name__ == '__main__':
    main()
