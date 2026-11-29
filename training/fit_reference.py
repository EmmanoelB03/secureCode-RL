"""Package frozen training vectors for a conservative domain check at inference."""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import joblib

from backend.app.analysis.classifier import load_model
from backend.app.datasets.core import ROOT, digest, load_split, write_json
from training.supervised import cleaned_source


def main():
    model, meta = load_model()
    rows = [r for r in load_split('all') if r['id'] in set(meta['training_ids'])]
    assert len(rows) == len(meta['training_ids'])
    matrix = model.named_steps['tfidf'].transform([cleaned_source(r['code'])[0] for r in rows])
    dest = ROOT / 'artifacts/supervised/reference.joblib'
    joblib.dump(matrix, dest)
    meta['reference_sha256'] = digest(dest.read_bytes())
    meta['reference_examples'] = len(rows)
    meta['version'] = 'supervised-2-domain-aware'
    meta['domain_threshold'] = 0.5
    meta['domain_note'] = ('Exploratory threshold chosen after inspecting external examples; '
                           'not independently validated.')
    write_json(ROOT / 'artifacts/supervised/model.json', meta)
    print(f'Packaged {len(rows)} training vectors')


if __name__ == '__main__':
    main()
