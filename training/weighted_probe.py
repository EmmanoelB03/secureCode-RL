"""Small validation-only search for a domain-balanced educational classifier.

The external datasets were already inspected; this is post-hoc and not a
confirmation of generalization. No model is installed by this script.
"""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from backend.app.datasets.core import ROOT, digest, write_json
from training.mixed_probe import build, codedna, pyvul
from training.supervised import cleaned_source, metrics
from backend.app.datasets.core import load_split


def original(split):
    return [(r['id'], cleaned_source(r['code'])[0], int(r['vulnerable']), r['group'])
            for r in load_split(split)]


def score(model, rows, threshold):
    prediction = (model.decision_function([r[1] for r in rows]) >= threshold).astype(int)
    return metrics([r[2] for r in rows], prediction)


def main():
    import subprocess
    pyvul_commit = subprocess.check_output(
        ['git', '-C', str(ROOT / 'datasets/raw/Dataset_PyVul'), 'rev-parse', 'HEAD'], text=True).strip()
    codedna_commit = subprocess.check_output(
        ['git', '-C', str(ROOT / 'datasets/raw/CodeDNA'), 'rev-parse', 'HEAD'], text=True).strip()
    assert pyvul_commit == 'd62d9fa7297a1e300675a597cf69e625ca242ee2'
    assert codedna_commit == '1340dfb3f083a964aff2a613de6bfe0f7514c3d1'
    ow_train, ow_val, ow_test = original('train'), original('validation'), original('test')
    py_train, py_val, py_test = pyvul('train'), pyvul('validation'), pyvul('test')
    assert not {r[3] for r in py_train} & {r[3] for r in py_val + py_test}
    assert not {r[3] for r in py_val} & {r[3] for r in py_test}
    trials = []
    for kind in ('word', 'char'):
        for external_weight in (.5, 1., 2.):
            model = build(kind)
            rows = ow_train + py_train
            weights = [1.] * len(ow_train) + [external_weight] * len(py_train)
            model.fit([r[1] for r in rows], [r[2] for r in rows], clf__sample_weight=weights)
            for threshold in (0., .2):
                ow = score(model, ow_val, threshold)
                py = score(model, py_val, threshold)
                trials.append({'kind': kind, 'external_weight': external_weight,
                               'threshold': threshold, 'owasp_validation': ow,
                               'pyvul_validation': py,
                               'selection_score': min(ow['macro_f1'], py['macro_f1'])})
    best = max(trials, key=lambda t: (t['selection_score'],
                                      t['owasp_validation']['macro_f1'] + t['pyvul_validation']['macro_f1'],
                                      -t['external_weight']))
    train = ow_train + ow_val + py_train + py_val
    model = build(best['kind'])
    model.fit([r[1] for r in train], [r[2] for r in train],
              clf__sample_weight=[1.] * len(ow_train + ow_val) +
                                  [best['external_weight']] * len(py_train + py_val))
    evaluation = {name: score(model, rows, best['threshold']) for name, rows in
                  [('OWASP_test', ow_test), ('PyVul_test', py_test), ('CodeDNA', codedna())]}
    result = {'exploratory': True, 'post_hoc': True,
              'selection': 'maximize minimum macro-F1 of OWASP and PyVul validation',
              'pyvul_commit': pyvul_commit, 'codedna_commit': codedna_commit,
              'owasp_sha256': digest((ROOT / 'datasets/processed/all.json').read_bytes()),
              'trials': trials, 'selected': best, 'test': evaluation,
              'training_counts': {'OWASP': len(ow_train + ow_val), 'PyVul': len(py_train + py_val)}}
    write_json(ROOT / 'artifacts/supervised/weighted_probe.json', result)
    print(json.dumps({'selected': best, 'test': evaluation}, indent=2))


if __name__ == '__main__':
    main()
