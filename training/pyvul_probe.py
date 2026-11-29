"""Second external transfer check; never fits or selects using PyVul labels."""
import collections
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from backend.app.analysis.classifier import classify, load_model
from backend.app.analysis.static import analyze
from backend.app.datasets.core import ROOT, digest, load_split, write_json
from training.supervised import cleaned_source, metrics

SOURCE = ROOT / 'datasets/raw/Dataset_PyVul'
COMMIT = 'd62d9fa7297a1e300675a597cf69e625ca242ee2'


def main():
    import subprocess
    assert subprocess.check_output(['git', '-C', str(SOURCE), 'rev-parse', 'HEAD'], text=True).strip() == COMMIT
    model, meta = load_model()
    training = {digest(cleaned_source(r['code'])[0].encode()) for r in load_split('all')
                if r['id'] in set(meta['training_ids'])}
    output = []
    for split in ('train', 'validation', 'test'):
        path = SOURCE / 'data/pilot-5cwe-v2' / (split + '.jsonl')
        for line in path.read_text().splitlines():
            row = json.loads(line)
            if not set(row['cwes']) & {'CWE-78', 'CWE-89'}:
                continue
            code = row['code']
            try:
                clean = cleaned_source(code)[0]
            except ValueError:
                clean = None
                result = {'status': 'unsupported'}
                raw_ml = None
            else:
                result = classify(code)
                raw_ml = int(model.predict([clean])[0])
            output.append({
                'id': row['model_sample_id'], 'split': split, 'group': row['split_group_id'],
                'cwes': row['cwes'], 'label': row['target_label'],
                'raw_ml': raw_ml,
                'ast': int(bool(analyze(code)['alerts'])),
                'hybrid_status': result['status'], 'hybrid_positive': result.get('positive'),
                'duplicate_in_training': clean is not None and digest(clean.encode()) in training,
                'source_sha256': digest(code.encode()),
            })
    assert len(output) == 98 and len({r['id'] for r in output}) == len(output)
    supported = [r for r in output if r['raw_ml'] is not None]
    y = [int(r['label'] != 'SAFE') for r in supported]
    decided = [r for r in output if r['hybrid_status'] == 'completed']
    summary = {
        'examples': len(output), 'groups': len({r['group'] for r in output}),
        'splits': dict(collections.Counter(r['split'] for r in output)),
        'labels': dict(collections.Counter(r['label'] for r in output)),
        'raw_ml': metrics(y, [r['raw_ml'] for r in supported]),
        'ast': metrics([int(r['label'] != 'SAFE') for r in output], [r['ast'] for r in output]),
        'hybrid_decided': metrics([int(r['label'] != 'SAFE') for r in decided],
                                  [int(r['hybrid_positive']) for r in decided]) if decided else None,
        'hybrid_coverage': len(decided) / len(output),
        'supported_count': len(supported),
        'unsupported_by_label': dict(collections.Counter(r['label'] for r in output
                                                        if r['hybrid_status'] == 'unsupported')),
        'inconclusive_by_label': dict(collections.Counter(r['label'] for r in output
                                                         if r['hybrid_status'] == 'inconclusive')),
        'duplicates_in_training': sum(r['duplicate_in_training'] for r in output),
    }
    write_json(ROOT / 'artifacts/supervised/pyvul_probe.json', {
        'source': 'hongthanh909/Dataset_PyVul', 'commit': COMMIT,
        'note': 'Exploratory code chunks; before/after pairs and multiple chunks may share fix commits.',
        'model_sha256': meta['model_sha256'], 'summary': summary, 'predictions': output})
    print(json.dumps(summary, indent=2))


if __name__ == '__main__':
    main()
