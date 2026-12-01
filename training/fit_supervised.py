"""Fit the served classifier: LinearSVC over style-independent sink features.

Selection uses only the OWASP demonstrative train/validation split; the test
split is never consulted.  The previous word TF-IDF model (supervised-2) is kept
in artifacts/supervised/legacy/ for comparison.
"""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import joblib
import sklearn
from sklearn.metrics import f1_score
from backend.app.datasets.core import ROOT, load_split, write_json, digest
from training.sink_model_check import sink_model, sink_text, C_GRID


def main():
    train, val = load_split('train'), load_split('validation')
    assert not {r['group'] for r in train} & {r['group'] for r in val}
    x = [sink_text(r['code']) for r in train]
    xv = [sink_text(r['code']) for r in val]
    y = [int(r['vulnerable']) for r in train]
    yv = [int(r['vulnerable']) for r in val]
    candidates = []
    for c in C_GRID:
        model = sink_model(c).fit(x, y)
        candidates.append(dict(kind='linearsvc', representation='sink_features', C=c, class_weight='balanced',
                               train_f1=float(f1_score(y, model.predict(x))),
                               validation_f1=float(f1_score(yv, model.predict(xv))),
                               validation_macro_f1=float(f1_score(yv, model.predict(xv), average='macro'))))
    best = max(candidates, key=lambda c: (c['validation_macro_f1'], -c['C']))
    model = sink_model(best['C']).fit(x + xv, y + yv)
    dest = ROOT / 'artifacts/supervised'
    joblib.dump(model, dest / 'model.joblib')
    weights = dict(zip(model.named_steps['tfidf'].get_feature_names_out().tolist(),
                       model.named_steps['clf'].coef_[0].round(4).tolist()))
    metadata = dict(version='supervised-3-sink-features', representation='sink_features',
                    sklearn=sklearn.__version__, selected=best, candidates=candidates,
                    selection='validation macro-F1 only; refit train+validation; smallest C on ties',
                    training_ids=[r['id'] for r in train + val], test_used=False,
                    feature_weights=dict(sorted(weights.items(), key=lambda kv: -kv[1])),
                    preprocessing_sha256=digest((ROOT / 'training/supervised.py').read_bytes()),
                    features_sha256=digest((ROOT / 'training/abstract_features.py').read_bytes()),
                    model_sha256=digest((dest / 'model.joblib').read_bytes()))
    write_json(dest / 'model.json', metadata)
    print(best)
    print(metadata['feature_weights'])


if __name__ == '__main__':
    main()
