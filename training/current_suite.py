"""Reproducible, read-only evaluation sequence for the currently served hybrid."""
import contextlib
import io
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from backend.app.analysis.classifier import classify, load_model
from backend.app.datasets.core import ROOT, digest, load_split, write_json
from training.cybernative_probe import SOURCE as CYBER_SOURCE, code_only, main as cyber_main
from training.external_probe import SOURCE as CODEDNA_SOURCE, main as codedna_main, source_text
from training.pyvul_probe import SOURCE as PYVUL_SOURCE, main as pyvul_main
from training.supervised import metrics


def source_cases():
    for row in load_split('test'):
        yield 'OWASP_test', row['id'], row['code']
    for folder in ('v3b2', 'v3c1'):
        for split in ('train', 'validation', 'test'):
            path = CODEDNA_SOURCE / 'data/research' / folder / 'official' / (split + '.jsonl')
            for line in path.read_text().splitlines():
                row = json.loads(line)
                if row['cwe_id'] in {'CWE-89', 'CWE-78', 'CWE-94', 'CWE-614', 'CWE-330'}:
                    yield 'CodeDNA', row['id'], source_text(row)
    for split in ('train', 'validation', 'test'):
        path = PYVUL_SOURCE / 'data/pilot-5cwe-v2' / (split + '.jsonl')
        for line in path.read_text().splitlines():
            row = json.loads(line)
            if set(row['cwes']) & {'CWE-89', 'CWE-78'}:
                yield 'PyVul', row['model_sample_id'], row['code']
    for line in (CYBER_SOURCE / 'data/pairs.jsonl').read_text().splitlines():
        row = json.loads(line)
        if row['lang'] == 'python' and row['cwe'] in {'CWE-89', 'CWE-78'}:
            for side in ('rejected', 'chosen'):
                yield 'CyberNative', row['id'] + '/' + side, code_only(row[side])


def main():
    # All three probes verify pinned source commits before writing their reports.
    with contextlib.redirect_stdout(io.StringIO()):
        codedna_main()
        pyvul_main()
        cyber_main()
    model, meta = load_model()
    local = load_split('test')
    local_pred = [classify(r['code']) for r in local]
    local_metrics = metrics([int(r['vulnerable']) for r in local],
                            [int(p['positive']) for p in local_pred])
    consistency = []
    for source, rid, code in source_cases():
        original = classify(code)
        commented = classify('# Unrelated annotation for stability check\n' + code)
        same = (original['status'], original.get('positive')) == (
            commented['status'], commented.get('positive'))
        consistency.append({'source': source, 'id': rid, 'stable': same})
    cyber = json.loads((ROOT / 'artifacts/supervised/cybernative_probe.json').read_text())
    pairs = {}
    for row in cyber['predictions']:
        pairs.setdefault(row['id'], {})[row['side']] = row
    pair_alerts = sum(p['rejected']['hybrid_positive'] is True and
                      p['chosen']['hybrid_positive'] is not True for p in pairs.values())
    sources = {name: json.loads((ROOT / f'artifacts/supervised/{file}').read_text())['summary']
               for name, file in [('CodeDNA', 'external_probe.json'),
                                  ('PyVul', 'pyvul_probe.json'),
                                  ('CyberNative', 'cybernative_probe.json')]}
    result = {'model_version': meta['version'], 'model_sha256': meta['model_sha256'],
              'reference_sha256': meta['reference_sha256'], 'domain_threshold': meta['domain_threshold'],
              'local_holdout': local_metrics, 'external': sources,
              'cybernative_pairs_vulnerable_alert_and_fixed_not_alerted': pair_alerts,
              'cybernative_pairs': len(pairs),
              'comment_stability': {'cases': len(consistency),
                                    'unchanged': sum(r['stable'] for r in consistency),
                                    'changes': [r for r in consistency if not r['stable']]},
              'dataset_sha256': digest((ROOT / 'datasets/processed/all.json').read_bytes())}
    write_json(ROOT / 'artifacts/supervised/current_suite.json', result)
    print(json.dumps(result, indent=2))


if __name__ == '__main__':
    main()
