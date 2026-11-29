"""Post-hoc transfer experiment: compare word/character TF-IDF, with/without PyVul train rows.

No candidate is deployed from these already-inspected holdouts.
"""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.pipeline import Pipeline
from sklearn.svm import LinearSVC

from backend.app.datasets.core import ROOT, digest, load_split, write_json
from training.supervised import cleaned_source, metrics

PYVUL = ROOT / 'datasets/raw/Dataset_PyVul/data/pilot-5cwe-v2'
CODEDNA = ROOT / 'datasets/raw/CodeDNA/data/research'
SCOPE = {'CWE-78', 'CWE-89', 'CWE-94', 'CWE-614', 'CWE-330'}


def clean_or_none(code):
    try:
        return cleaned_source(code)[0]
    except ValueError:
        return None


def pyvul(split):
    rows = []
    for line in (PYVUL / (split + '.jsonl')).read_text().splitlines():
        row = json.loads(line)
        if not set(row['cwes']) & SCOPE:
            continue
        code = clean_or_none(row['code'])
        if code is not None:
            rows.append((row['model_sample_id'], code, int(row['target_label'] != 'SAFE'), row['split_group_id']))
    return rows


def codedna():
    rows = []
    for folder in ('v3b2', 'v3c1'):
        for split in ('train', 'validation', 'test'):
            for line in (CODEDNA / folder / 'official' / (split + '.jsonl')).read_text().splitlines():
                row = json.loads(line)
                if row['cwe_id'] not in SCOPE:
                    continue
                files = row.get('code_files')
                source = '\n\n'.join(f['code'] for f in files) if isinstance(files, list) and files else row['code']
                rows.append((row['id'], cleaned_source(source)[0], int(row['label'] == 'insecure'), folder))
    return rows


def build(kind):
    if kind == 'word':
        vectorizer = TfidfVectorizer(token_pattern=r'(?u)\b\w+\b|[^\w\s]',
                                     ngram_range=(1, 2), max_features=50000, sublinear_tf=True)
    else:
        vectorizer = TfidfVectorizer(analyzer='char', ngram_range=(3, 5),
                                     max_features=100000, sublinear_tf=True)
    return Pipeline([('tfidf', vectorizer),
                     ('clf', LinearSVC(C=1, class_weight='balanced', random_state=42))])


def main():
    original = load_split('train') + load_split('validation')
    local_test = load_split('test')
    original_rows = [(r['id'], cleaned_source(r['code'])[0], int(r['vulnerable']), r['group'])
                     for r in original]
    holdouts = {'OWASP_test': [(r['id'], cleaned_source(r['code'])[0], int(r['vulnerable']), r['group'])
                              for r in local_test],
                'PyVul_validation': pyvul('validation'), 'PyVul_test': pyvul('test'),
                'CodeDNA': codedna()}
    pyvul_train = pyvul('train')
    assert not {r[3] for r in pyvul_train} & {r[3] for r in holdouts['PyVul_test']}
    output = []
    for kind in ('word', 'char'):
        for mixed in (False, True):
            train = original_rows + pyvul_train if mixed else original_rows
            model = build(kind).fit([r[1] for r in train], [r[2] for r in train])
            evaluation = {}
            for name, rows in holdouts.items():
                pred = model.predict([r[1] for r in rows])
                evaluation[name] = metrics([r[2] for r in rows], pred)
            output.append({'representation': kind, 'mixed_training': mixed,
                           'training_examples': len(train), 'metrics': evaluation})
    report = {'exploratory': True, 'post_hoc': True,
              'note': 'Both external sources already inspected. This is not independent model selection.',
              'owasp_sha256': digest((ROOT / 'datasets/processed/all.json').read_bytes()),
              'pyvul_train_supported': len(pyvul_train),
              'holdout_counts': {k: len(v) for k, v in holdouts.items()},
              'candidates': output}
    write_json(ROOT / 'artifacts/supervised/mixed_probe.json', report)
    print(json.dumps(report, indent=2))


if __name__ == '__main__':
    main()
