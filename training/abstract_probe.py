"""Overfitting check: word TF-IDF (current) versus style-independent abstract tokens.

Protocol, fixed before running:
* Training: OWASP train (338) alone, or OWASP train + PyVul train (CWE-78/89).
* Selection: per representation, maximise the minimum macro-F1 over OWASP
  validation and PyVul validation; tie-break by mean.  Tests are not consulted.
* Refit the chosen configuration on train + both validations, then report
  OWASP test, PyVul test, CodeDNA and CyberNative.
* Overfitting is read from the train-versus-validation gap of the selection fit
  and from the in-domain versus external gap of the refit.

CodeDNA, PyVul and CyberNative were inspected in earlier experiments, so the
external numbers are post-hoc evidence, not an independent confirmation.
"""
import json
import sys
import warnings
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from sklearn.exceptions import ConvergenceWarning
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import Pipeline
from sklearn.svm import LinearSVC

from backend.app.datasets.core import ROOT, load_split, write_json
from training.abstract_features import abstract_source, abstract_with_sinks, sink_tokens
from training.cybernative_probe import SOURCE as CYBER, code_only
from training.mixed_probe import CODEDNA, PYVUL, SCOPE
from training.supervised import cleaned_source, metrics

warnings.simplefilter('ignore', ConvergenceWarning)


def word_text(code):
    try:
        return cleaned_source(code)[0]
    except ValueError:
        return None


REPRESENTATIONS = {
    'word': dict(text=word_text, vectorizer=lambda: TfidfVectorizer(
        token_pattern=r'(?u)\b\w+\b|[^\w\s]', ngram_range=(1, 2), max_features=50000, sublinear_tf=True)),
    'abstract': dict(text=abstract_source, vectorizer=lambda: TfidfVectorizer(
        token_pattern=r'\S+', lowercase=False, ngram_range=(1, 3), min_df=2, sublinear_tf=True)),
    'sinks': dict(text=lambda code: ' '.join(sink_tokens(code)), vectorizer=lambda: TfidfVectorizer(
        token_pattern=r'\S+', lowercase=False, ngram_range=(1, 1), sublinear_tf=True)),
    'abstract+sinks': dict(text=abstract_with_sinks, vectorizer=lambda: TfidfVectorizer(
        token_pattern=r'\S+', lowercase=False, ngram_range=(1, 3), min_df=2, sublinear_tf=True)),
}
GRID = [('linearsvc', .1), ('linearsvc', 1.), ('logistic', .3), ('logistic', 3.)]


def build(representation, kind, c):
    clf = (LinearSVC(C=c, class_weight='balanced', random_state=42) if kind == 'linearsvc'
           else LogisticRegression(C=c, class_weight='balanced', max_iter=5000, random_state=42))
    return Pipeline([('tfidf', REPRESENTATIONS[representation]['vectorizer']()), ('clf', clf)])


# ---- raw sources: (id, code, label, group) ---------------------------------

def owasp(split):
    return [(r['id'], r['code'], int(r['vulnerable']), r['group']) for r in load_split(split)]


def pyvul(split):
    rows = []
    for line in (PYVUL / (split + '.jsonl')).read_text().splitlines():
        row = json.loads(line)
        if set(row['cwes']) & SCOPE:
            rows.append((row['model_sample_id'], row['code'], int(row['target_label'] != 'SAFE'),
                         row['split_group_id']))
    return rows


def codedna():
    rows = []
    for folder in ('v3b2', 'v3c1'):
        for split in ('train', 'validation', 'test'):
            for line in (CODEDNA / folder / 'official' / (split + '.jsonl')).read_text().splitlines():
                row = json.loads(line)
                if row['cwe_id'] in SCOPE:
                    files = row.get('code_files')
                    code = ('\n\n'.join(f['code'] for f in files)
                            if isinstance(files, list) and files else row['code'])
                    rows.append((row['id'], code, int(row['label'] == 'insecure'), folder))
    return rows


def cybernative():
    rows = []
    for line in (CYBER / 'data/pairs.jsonl').read_text().splitlines():
        item = json.loads(line)
        if item['lang'] == 'python' and item['cwe'] in {'CWE-78', 'CWE-89'}:
            for side, label in (('rejected', 1), ('chosen', 0)):
                rows.append((item['id'] + '/' + side, code_only(item[side]), label, item['shape']))
    return rows


def texts(representation, rows):
    """Rows the representation can read; the word baseline rejects untokenizable code."""
    convert = REPRESENTATIONS[representation]['text']
    out = []
    for rid, code, label, group in rows:
        text = convert(code)
        if text is not None:
            out.append((rid, text, label, group))
    return out


def score(model, rows):
    return metrics([r[2] for r in rows], model.predict([r[1] for r in rows]))


def short(m):
    c = m['confusion']
    return dict(n=m['examples'], f1=round(m['f1_positive'], 3), macro_f1=round(m['macro_f1'], 3),
                tp=c['tp'], fn=c['fn'], fp=c['fp'], tn=c['tn'])


def main():
    raw = {'owasp_train': owasp('train'), 'owasp_val': owasp('validation'), 'owasp_test': owasp('test'),
           'pyvul_train': pyvul('train'), 'pyvul_val': pyvul('validation'), 'pyvul_test': pyvul('test'),
           'codedna': codedna(), 'cybernative': cybernative()}
    assert not {r[3] for r in raw['pyvul_train']} & {r[3] for r in raw['pyvul_val'] + raw['pyvul_test']}
    report = {'protocol': __doc__.strip(), 'post_hoc_externals': True, 'results': []}
    for representation in REPRESENTATIONS:
        data = {k: texts(representation, v) for k, v in raw.items()}
        coverage = {k: f'{len(data[k])}/{len(raw[k])}' for k in raw}
        for mixed in (False, True):
            train = data['owasp_train'] + (data['pyvul_train'] if mixed else [])
            trials = []
            for kind, c in GRID:
                model = build(representation, kind, c).fit([r[1] for r in train], [r[2] for r in train])
                val = {'owasp': score(model, data['owasp_val']), 'pyvul': score(model, data['pyvul_val'])}
                trials.append(dict(kind=kind, C=c, train=short(score(model, train)),
                                   validation={k: short(v) for k, v in val.items()},
                                   selection=min(v['macro_f1'] for v in val.values()),
                                   mean=sum(v['macro_f1'] for v in val.values()) / 2))
            best = max(trials, key=lambda t: (t['selection'], t['mean']))
            refit_rows = train + data['owasp_val'] + data['pyvul_val']
            model = build(representation, best['kind'], best['C']).fit(
                [r[1] for r in refit_rows], [r[2] for r in refit_rows])
            tests = {k: short(score(model, data[k])) for k in ('owasp_test', 'pyvul_test', 'codedna', 'cybernative')}
            result = dict(representation=representation, mixed_training=mixed, coverage=coverage,
                          trials=trials, selected=dict(kind=best['kind'], C=best['C']),
                          refit_train=short(score(model, refit_rows)), tests=tests)
            report['results'].append(result)
            print(f"\n== {representation} | {'OWASP+PyVul' if mixed else 'OWASP'} | escolhido {best['kind']} C={best['C']}")
            print(f"   seleção: treino F1={best['train']['f1']}  val OWASP F1={best['validation']['owasp']['f1']}"
                  f"  val PyVul F1={best['validation']['pyvul']['f1']}")
            for k, v in tests.items():
                print(f"   {k:12s} {v}")
    write_json(ROOT / 'artifacts/supervised/abstract_probe.json', report)


if __name__ == '__main__':
    main()
