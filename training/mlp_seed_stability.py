"""Check initialization sensitivity of the mixed-data MLP chosen on validation."""
import json
import statistics
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from backend.app.datasets.core import ROOT, write_json
from training.alternative_models import build, cybernative, evaluate, fit
from training.mixed_probe import codedna, pyvul
from training.weighted_probe import original


def main():
    selection = json.loads((ROOT / 'artifacts/supervised/alternative_models.json').read_text())
    mlp = next(f for f in selection['families'] if f['family'] == 'mlp')
    # Match alternative_models.py's refit order; stochastic MLP fits depend on row order.
    train = original('train') + pyvul('train') + original('validation') + pyvul('validation')
    test = {'OWASP': original('test'), 'PyVul': pyvul('test'),
            'CodeDNA': codedna(), 'CyberNative': cybernative()}
    output = []
    for seed in (42, 43, 44):
        model = build('mlp', mlp['selected']).set_params(clf__random_state=seed)
        timing = fit(model, train)
        result = {name: evaluate(model, rows)['metrics'] for name, rows in test.items()}
        if seed == 42:
            assert all(result[name] == mlp['test'][name]['metrics'] for name in test), \
                'Seed 42 must reproduce the selected MLP refit exactly'
        output.append({'seed': seed, 'fit': timing, 'test': result})
    summary = {name: {'f1_mean': statistics.mean(row['test'][name]['f1_positive'] for row in output),
                      'f1_range': [min(row['test'][name]['f1_positive'] for row in output),
                                   max(row['test'][name]['f1_positive'] for row in output)],
                      'fp_range': [min(row['test'][name]['confusion']['fp'] for row in output),
                                   max(row['test'][name]['confusion']['fp'] for row in output)]}
               for name in test}
    report = {'exploratory': True, 'settings': mlp['selected'], 'seeds': output,
              'summary': summary,
              'note': 'Hyperparameters selected with seed 42 validation; tests previously inspected.'}
    write_json(ROOT / 'artifacts/supervised/mlp_seed_stability.json', report)
    print(json.dumps(summary, indent=2))


if __name__ == '__main__':
    main()
