"""Assess frozen experiments without retuning or selecting against test scores."""
import argparse
import json
import math
from pathlib import Path, PurePosixPath

from monitor.dataset.schema import PROFILE
from monitor.ml.benchmark_data import CONTRACTS
from monitor.ml.native import sha256


def verify_experiment(directory):
    root = Path(directory).resolve()
    manifest = json.loads((root / 'manifest.json').read_text(encoding='utf-8'))
    files = manifest.get('files')
    if not isinstance(files, dict) or 'report.json' not in files:
        raise ValueError('Invalid experiment inventory')
    actual = {p.relative_to(root).as_posix() for p in root.rglob('*') if p.is_file()}
    if actual != set(files) | {'manifest.json'}:
        raise ValueError('Experiment inventory differs')
    for name, digest in files.items():
        if (not isinstance(name, str) or '\\' in name or ':' in name
                or PurePosixPath(name).is_absolute() or '..' in PurePosixPath(name).parts):
            raise ValueError('Invalid artifact path')
        path = (root / name).resolve()
        if not path.is_relative_to(root) or sha256(path) != digest:
            raise ValueError(f'Experiment hash mismatch: {name}')
    return json.loads((root / 'report.json').read_text(encoding='utf-8'))


def assess_report(report):
    profile = report['feature_profile']
    budget = report['empirical_false_positive_budget']
    if profile not in CONTRACTS or type(budget) not in (int, float) or not math.isfinite(budget) or not 0 <= budget <= 1:
        raise ValueError('Invalid profile or false-positive budget')
    decisions = {}
    for algorithm, result in report['finalists'].items():
        failures = []
        for partition in ('validation', 'test'):
            metrics = result[partition]
            fpr, recall = metrics['false_positive_rate'], metrics['recall']
            if type(fpr) not in (float, int) or not math.isfinite(fpr) or not 0 <= fpr <= budget:
                failures.append(f'{partition} false-positive rate exceeds the {budget:g} budget or is undefined')
            if type(recall) not in (float, int) or not math.isfinite(recall) or not 0 < recall <= 1:
                failures.append(f'{partition} has no verified positive detections')
        if profile == PROFILE:
            office = result.get('office', {}).get('results', {})
            if set(office) != {'word', 'excel'}:
                failures.append('Word and Excel holdout evidence is missing')
            else:
                for app, metrics in office.items():
                    windows, active = metrics.get('windows'), metrics.get('nonempty_windows')
                    if type(windows) is not int or type(active) is not int or not 0 < active <= windows:
                        failures.append(f'{app} has no verified nonempty capture')
                    elif type(metrics.get('flagged_windows')) is not int or metrics['flagged_windows'] != 0:
                        failures.append(f'{app} benign windows were flagged or the result is invalid')
        decisions[algorithm] = dict(passed=not failures, failures=failures)
    selected = report['selected_algorithm']
    return dict(feature_profile=profile, selected_algorithm=selected,
                selected_candidate_passes_observed_checks=decisions[selected]['passed'],
                finalists=decisions, promotion_ready=False, live_enabled=False,
                meaning='Passing these observed checks is necessary but not sufficient for live deployment.',
                selection_unchanged=True, threshold_unchanged=True,
                limitation='This audit does not turn reused or limited holdouts into independent deployment evidence.')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('experiment', type=Path)
    parser.add_argument('--output', required=True, type=Path)
    args = parser.parse_args()
    if args.output.resolve().is_relative_to(args.experiment.resolve()):
        raise ValueError('Assessment output cannot be inside the immutable experiment')
    report = verify_experiment(args.experiment)
    assessment = assess_report(report)
    assessment['experiment_manifest_sha256'] = sha256(args.experiment / 'manifest.json')
    assessment['experiment'] = str(args.experiment.resolve())
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open('x', encoding='utf-8') as stream:
        stream.write(json.dumps(assessment, indent=2, allow_nan=False) + '\n')
    print(json.dumps(assessment))


if __name__ == '__main__':
    main()
