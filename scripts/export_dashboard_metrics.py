"""Export the metrics used by the dashboard from a completed experiment run."""

import argparse
import json
from pathlib import Path

from backend.app.datasets.core import ROOT, write_json


def dashboard_rows(experiments):
    fields = ('id', 'fold', 'seed', 'policy', 'metrics', 'by_cwe')
    return [{key: row[key] for key in fields if key in row} for row in experiments]


def dashboard_snapshot(metrics_dir):
    reports = {
        name: json.loads((metrics_dir / f'{name}.json').read_text())
        for name in ('training', 'test', 'curves', 'cross_validation')
    }
    test = reports['test']
    cv = reports['cross_validation']
    folds = [
        {
            'fold': fold['fold'],
            **{
                split: {key: fold[split][key] for key in ('count', 'treatable')}
                for split in ('train', 'validation', 'test')
            },
        }
        for fold in cv['folds']
    ]
    return {
        'training': reports['training'],
        'curves': reports['curves'],
        'evaluation': {'experiments': dashboard_rows(test['experiments']), 'caveat': test['caveat']},
        'cross_validation': {
            'examples': cv['examples'],
            'groups': cv['groups'],
            'folds': folds,
            'pooled': dashboard_rows(cv['pooled']),
            'experiments': dashboard_rows(cv['experiments']),
        },
    }


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('metrics_dir', type=Path)
    args = parser.parse_args()
    write_json(ROOT / 'artifacts/metrics/dashboard-current.json', dashboard_snapshot(args.metrics_dir))
