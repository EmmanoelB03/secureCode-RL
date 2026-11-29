"""Frozen evaluation on a new, paired Python corpus. Never executes dataset code."""
import collections
import json
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from backend.app.analysis.classifier import classify, load_model
from backend.app.analysis.static import analyze
from backend.app.datasets.core import ROOT, digest, load_split, write_json
from training.supervised import cleaned_source, metrics

SOURCE = ROOT / 'datasets/raw/CyberNativeDPOv2'
COMMIT = '8034a7c4fee19311a1d5a8f1b1bf75191102c39b'
SCOPE = {'CWE-78', 'CWE-89'}


def code_only(fenced):
    if not fenced.startswith('```python\n') or not fenced.rstrip().endswith('```'):
        raise ValueError('Unexpected code fence')
    return fenced[len('```python\n'):fenced.rfind('```')].rstrip() + '\n'


def summarize(rows):
    y = [r['label'] for r in rows]
    decided = [r for r in rows if r['hybrid_status'] == 'completed']
    return {'examples': len(rows), 'labels': dict(collections.Counter(str(x) for x in y)),
            'raw_ml': metrics(y, [r['raw_ml'] for r in rows]),
            'ast': metrics(y, [r['ast'] for r in rows]),
            'hybrid_decided': metrics([r['label'] for r in decided],
                                      [r['hybrid_positive'] for r in decided]) if decided else None,
            'hybrid_coverage': len(decided) / len(rows),
            'hybrid_status_by_label': dict(collections.Counter(
                f"{r['label']}/{r['hybrid_status']}" for r in rows)),
            'normalized_duplicates_in_training': sum(r['duplicate_in_training'] for r in rows)}


def main():
    assert subprocess.check_output(['git', '-C', str(SOURCE), 'rev-parse', 'HEAD'], text=True).strip() == COMMIT
    model, meta = load_model()
    trained_ids = set(meta['training_ids'])
    training_hashes = {digest(cleaned_source(r['code'])[0].encode()) for r in load_split('all')
                       if r['id'] in trained_ids}
    rows = []
    pair_ids = []
    for line in (SOURCE / 'data/pairs.jsonl').read_text().splitlines():
        item = json.loads(line)
        if item['lang'] != 'python' or item['cwe'] not in SCOPE:
            continue
        pair_ids.append(item['id'])
        for side, label in (('rejected', 1), ('chosen', 0)):
            code = code_only(item[side])
            text = cleaned_source(code)[0]
            result = classify(code)
            rows.append({'id': item['id'], 'side': side, 'label': label, 'cwe': item['cwe'],
                         'shape': item['shape'], 'raw_ml': int(model.predict([text])[0]),
                         'ast': int(bool(analyze(code)['alerts'])),
                         'hybrid_status': result['status'], 'hybrid_positive': result.get('positive'),
                         'duplicate_in_training': digest(text.encode()) in training_hashes,
                         'source_sha256': digest(code.encode())})
    assert len(pair_ids) == len(set(pair_ids)) == 45 and len(rows) == 90
    report = {'source': 'CyberNative/Code_Vulnerability_Security_DPO_v2',
              'commit': COMMIT, 'license': 'Apache-2.0', 'model_sha256': meta['model_sha256'],
              'note': 'New paired synthetic external source; pairs belong to a few repeated shapes.',
              'summary': summarize(rows),
              'by_cwe': {c: summarize([r for r in rows if r['cwe'] == c]) for c in sorted(SCOPE)},
              'predictions': rows}
    write_json(ROOT / 'artifacts/supervised/cybernative_probe.json', report)
    print(json.dumps({'summary': report['summary'], 'by_cwe': report['by_cwe']}, indent=2))


if __name__ == '__main__':
    main()
