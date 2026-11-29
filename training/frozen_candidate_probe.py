"""Score the previously selected mixed candidate on CyberNative without retuning."""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from backend.app.datasets.core import ROOT, write_json
from training.cybernative_probe import COMMIT, SOURCE, code_only
from training.weighted_probe import original, pyvul, build, score
from training.supervised import cleaned_source


def main():
    import subprocess
    assert subprocess.check_output(['git', '-C', str(SOURCE), 'rev-parse', 'HEAD'], text=True).strip() == COMMIT
    selection = json.loads((ROOT / 'artifacts/supervised/weighted_probe.json').read_text())['selected']
    train_ow = original('train') + original('validation')
    train_py = pyvul('train') + pyvul('validation')
    model = build(selection['kind'])
    model.fit([r[1] for r in train_ow + train_py], [r[2] for r in train_ow + train_py],
              clf__sample_weight=[1.] * len(train_ow) + [selection['external_weight']] * len(train_py))
    rows = []
    for line in (SOURCE / 'data/pairs.jsonl').read_text().splitlines():
        item = json.loads(line)
        if item['lang'] != 'python' or item['cwe'] not in {'CWE-78', 'CWE-89'}:
            continue
        for side, label in (('rejected', 1), ('chosen', 0)):
            rows.append((item['id'] + '/' + side, cleaned_source(code_only(item[side]))[0], label, item['shape']))
    result = {'selection': {k: selection[k] for k in ('kind', 'external_weight', 'threshold')},
              'source_commit': COMMIT, 'train_counts': {'OWASP': len(train_ow), 'PyVul': len(train_py)},
              'metrics': score(model, rows, selection['threshold'])}
    write_json(ROOT / 'artifacts/supervised/frozen_candidate_probe.json', result)
    print(json.dumps(result, indent=2))


if __name__ == '__main__':
    main()
