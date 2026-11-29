"""Frozen-model transfer check on CodeDNA v0.1.0; never trains on external data."""
import collections
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from backend.app.analysis.classifier import classify, load_model
from backend.app.analysis.static import analyze
from backend.app.datasets.core import ROOT, digest, load_split, write_json
from training.supervised import cleaned_source, metrics

SOURCE = ROOT / 'datasets/raw/CodeDNA'
FAMILIES = {'CWE-89', 'CWE-78', 'CWE-94', 'CWE-614', 'CWE-330'}


def source_text(row):
    files = row.get('code_files')
    if isinstance(files, list) and files:
        return '\n\n'.join(f['code'] for f in files)
    return row['code']


def main():
    commit = __import__('subprocess').check_output(
        ['git', '-C', str(SOURCE), 'rev-parse', 'HEAD'], text=True).strip()
    if commit != '1340dfb3f083a964aff2a613de6bfe0f7514c3d1':
        raise ValueError('CodeDNA release commit differs')
    model, meta = load_model()
    original = load_split('all')
    trained = [r for r in original if r['id'] in set(meta['training_ids'])]
    training_hashes = {digest(cleaned_source(r['code'])[0].encode()) for r in trained}
    vectorizer = model.named_steps['tfidf']
    classifier = model.named_steps['clf']
    training_vectors = vectorizer.transform([cleaned_source(r['code'])[0] for r in trained])
    local_test = [r for r in original if r['id'] not in set(meta['training_ids'])]
    local_vectors = vectorizer.transform([cleaned_source(r['code'])[0] for r in local_test])
    rows = []
    for config, folder in [('official', 'v3b2'), ('official_3c1', 'v3c1')]:
        for split in ('train', 'validation', 'test'):
            file = SOURCE / 'data/research' / folder / 'official' / (split + '.jsonl')
            for line in file.read_text().splitlines():
                row = json.loads(line)
                code = source_text(row)
                cleaned = cleaned_source(code)[0]
                vector = vectorizer.transform([cleaned])
                margin = float(classifier.decision_function(vector)[0])
                pred = int(margin > 0)
                hybrid = classify(code)
                rows.append(dict(id=row['id'], config=config, split=split,
                                 cwe=row['cwe_id'], label=row['label'], prediction=pred,
                                 hybrid_status=hybrid['status'], hybrid_positive=hybrid.get('positive'),
                                 decision_margin=margin, known_features=int(vector.nnz),
                                 nearest_training_cosine=float((vector @ training_vectors.T).max()),
                                 ast_prediction=int(bool(analyze(code)['alerts'])),
                                 normalized_duplicate_in_training=(digest(cleaned.encode()) in training_hashes),
                                 source_sha256=digest(code.encode())))
    assert len(rows) == 115 and len({r['id'] for r in rows}) == 115
    eligible = [r for r in rows if r['cwe'] in FAMILIES]
    y = [int(r['label'] == 'insecure') for r in eligible]
    decided = [r for r in eligible if r['hybrid_status'] == 'completed']
    summary = {
        'eligible': len(eligible), 'all': len(rows),
        'labels': dict(collections.Counter(r['label'] for r in eligible)),
        'by_cwe': {c: metrics([int(r['label'] == 'insecure') for r in eligible if r['cwe'] == c],
                             [r['prediction'] for r in eligible if r['cwe'] == c])
                   for c in sorted({r['cwe'] for r in eligible})},
        'model': metrics(y, [r['prediction'] for r in eligible]),
        'ast': metrics(y, [r['ast_prediction'] for r in eligible]),
        'hybrid_decided': metrics([int(r['label'] == 'insecure') for r in decided],
                                  [int(r['hybrid_positive']) for r in decided]) if decided else None,
        'hybrid_coverage': len(decided) / len(eligible),
        'hybrid_status_by_label': dict(collections.Counter(
            f"{r['label']}/{r['hybrid_status']}" for r in eligible)),
        'out_of_scope_count': len(rows) - len(eligible),
        'out_of_scope_positive_predictions': sum(r['prediction'] for r in rows if r['cwe'] not in FAMILIES),
        'normalized_duplicates_in_training': sum(r['normalized_duplicate_in_training'] for r in rows),
        'eligible_margin_range': [min(r['decision_margin'] for r in eligible),
                                  max(r['decision_margin'] for r in eligible)],
        'eligible_known_features_mean': sum(r['known_features'] for r in eligible) / len(eligible),
        'training_known_features_mean': training_vectors.nnz / len(trained),
        'local_test_known_features_mean': local_vectors.nnz / len(local_test),
        'local_test_nearest_training_cosine_mean': float(
            (local_vectors @ training_vectors.T).max(axis=1).toarray().mean()),
        'eligible_nearest_training_cosine_mean': sum(r['nearest_training_cosine'] for r in eligible) / len(eligible),
        'by_config_split': {f'{config}/{split}': metrics(
            [int(r['label'] == 'insecure') for r in subset], [r['prediction'] for r in subset])
            for config in ('official', 'official_3c1') for split in ('train', 'validation', 'test')
            if (subset := [r for r in eligible if r['config'] == config and r['split'] == split])},
    }
    report = {'source': 'Helinity/python-security-benchmark', 'release': 'v0.1.0',
              'commit': commit, 'license': 'Apache-2.0', 'model_sha256': meta['model_sha256'],
              'exploratory': True, 'model_frozen': True, 'summary': summary, 'examples': rows}
    write_json(ROOT / 'artifacts/supervised/external_probe.json', report)
    print(json.dumps(summary, indent=2))


if __name__ == '__main__':
    main()
