"""Bounded RF/XGBoost experiments with selection isolated from final test data.

Run with ``python -m monitor.ml.benchmark --help``. No live configuration is changed.
"""
import argparse
from collections import Counter
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import importlib.metadata
import json
import math
from pathlib import Path
import tempfile
import time

from monitor.dataset.schema import FEATURE_NAMES, PROFILE
from monitor.ml.benchmark_data import PE_PROFILE, validate_dataset, load_native_data, load_pe
from monitor.ml.model_artifact import load_artifact, save_artifact, write_json
from monitor.ml.native import NativeSample, capture_metrics, sha256, zero_false_positive_threshold
from monitor.ml.train import _metrics, choose_threshold


@dataclass(frozen=True)
class Candidate:
    algorithm: str
    parameters: dict
    excluded_features: tuple = ()


def default_candidates(profile):
    base = [Candidate('xgboost', dict(max_depth=d, min_child_weight=c, reg_lambda=r))
            for d, c, r in ((2, 1, 1), (3, 5, 1), (3, 1, 5), (4, 5, 5))]
    base += [Candidate('random_forest', dict(max_depth=d, min_samples_leaf=l, max_features=f))
             for d, l, f in ((6, 1, 'sqrt'), (10, 2, 'sqrt'), (12, 4, 1.), (12, 2, .7))]
    masks = ((), ('directories',)) if profile == PROFILE else ((),)
    return tuple(Candidate(c.algorithm, dict(c.parameters), mask) for mask in masks for c in base)


def budget_threshold(labels, scores, budget):
    import numpy as np

    scores = np.asarray(scores, dtype=np.float32).astype(float)
    if budget == 0:
        return zero_false_positive_threshold(labels, scores)
    result = choose_threshold(labels, scores, max_fpr=budget)
    if result > float(scores.max()):
        return float(np.nextafter(np.float32(scores.max()), np.float32(math.inf)))
    return float(np.float32(result))


def balanced_weights(rows, indices):
    import numpy as np

    counts = Counter(rows[i].group for i in indices)
    weights = np.asarray([len(indices) / (len(counts) * counts[rows[i].group]) for i in indices])
    labels = np.asarray([rows[i].label for i in indices])
    if set(labels) != {0, 1}:
        raise ValueError('Fit partition needs both classes')
    weights[labels == 1] *= weights[labels == 0].sum() / weights[labels == 1].sum()
    return weights


def _validate_candidates(candidates, feature_names, n_estimators, early_stopping_rounds, seed):
    if (not 1 <= len(candidates) <= 32 or type(seed) is not int or not 0 <= seed < 2**32
            or type(n_estimators) is not int or not 1 <= early_stopping_rounds <= n_estimators <= 1000):
        raise ValueError('Invalid bounded training configuration')
    for c in candidates:
        if (not set(c.excluded_features) < set(feature_names)
                or len(set(c.excluded_features)) != len(c.excluded_features)):
            raise ValueError('Invalid feature ablation')
        p = c.parameters
        if c.algorithm == 'xgboost':
            if set(p) != {'max_depth', 'min_child_weight', 'reg_lambda'}:
                raise ValueError('Unsupported XGBoost search parameters')
            if any(type(p[k]) not in (int, float) or not math.isfinite(p[k]) or not 0 <= p[k] <= 100
                   for k in ('min_child_weight', 'reg_lambda')):
                raise ValueError('Invalid XGBoost regularization')
        elif c.algorithm == 'random_forest':
            if set(p) != {'max_depth', 'min_samples_leaf', 'max_features'}:
                raise ValueError('Unsupported Random Forest search parameters')
            if type(p['min_samples_leaf']) is not int or not 1 <= p['min_samples_leaf'] <= 100:
                raise ValueError('Invalid Random Forest leaf size')
            f = p['max_features']
            if f != 'sqrt' and (type(f) not in (float, int) or not 0 < f <= 1):
                raise ValueError('Invalid Random Forest feature sampling')
        else:
            raise ValueError('Unsupported algorithm')
        if type(p['max_depth']) is not int or not 1 <= p['max_depth'] <= 16:
            raise ValueError('Invalid tree depth')


def _fit(data, matrix, target, indices, candidate, trees, seed, validation=None, early=20):
    mask = [i for i, name in enumerate(data.feature_names) if name not in candidate.excluded_features]
    x = matrix[:, mask]
    kwargs = dict(candidate.parameters, n_estimators=trees, random_state=seed, n_jobs=2)
    weights = balanced_weights(data.rows, indices)
    if candidate.algorithm == 'random_forest':
        from sklearn.ensemble import RandomForestClassifier
        model = RandomForestClassifier(**kwargs)
        model.fit(x[indices], target[indices], sample_weight=weights)
        rounds = trees
    else:
        import xgboost as xgb
        kwargs.update(tree_method='hist', device='cpu', objective='binary:logistic', eval_metric='logloss',
                      learning_rate=.1 if data.profile == PROFILE else .05, subsample=1., colsample_bytree=1.)
        if validation is not None:
            kwargs['callbacks'] = [xgb.callback.EarlyStopping(rounds=early, metric_name='logloss',
                                                             data_name='validation_0', save_best=True)]
        model = xgb.XGBClassifier(**kwargs)
        fit_args = dict(sample_weight=weights, verbose=False)
        if validation is not None:
            fit_args['eval_set'] = [(x[validation], target[validation])]
        model.fit(x[indices], target[indices], **fit_args)
        rounds = model.get_booster().num_boosted_rounds()
    return model, mask, rounds


def _evaluate(data, indices, scores, threshold):
    import numpy as np

    rows = [data.rows[i] for i in indices]
    report = _metrics([r.label for r in rows], scores, threshold)
    report['simulated_attack' if data.profile == PROFILE else 'malicious'] = report.pop('ransomware')
    if data.profile == PROFILE:
        samples = [NativeSample(r.group, r.cohort, r.partition, r.label, r.features) for r in rows]
        capture, _ = capture_metrics(samples, scores, threshold)
        report['capture'] = capture
    else:
        counts = Counter(r.group for r in rows)
        weights = np.asarray([1. / counts[r.group] for r in rows])
        y, predicted = np.asarray([r.label for r in rows]), np.asarray(scores) >= threshold
        tn, fp, fn, tp = (float(weights[(y == a) & (predicted == b)].sum()) for a, b in ((0, 0), (0, 1), (1, 0), (1, 1)))
        report['equal_pattern_weight'] = dict(recall=tp / (tp + fn), false_positive_rate=fp / (fp + tn),
                                             precision=tp / (tp + fp) if tp + fp else 0.,
                                             accuracy=(tp + tn) / (tp + tn + fp + fn))
    return report


def _grouped_cv(data, train, seed):
    import numpy as np
    from sklearn.model_selection import StratifiedGroupKFold

    rows = [data.rows[i] for i in train]
    splitter = StratifiedGroupKFold(n_splits=3, shuffle=True, random_state=seed)
    result = []
    for fit, score in splitter.split(np.zeros(len(rows)), [r.label for r in rows], [r.group for r in rows]):
        fit, score = [train[i] for i in fit], [train[i] for i in score]
        if any({data.rows[i].label for i in part} != {0, 1} for part in (fit, score)):
            raise ValueError('Each CV fold needs both classes')
        if {data.rows[i].group for i in fit} & {data.rows[i].group for i in score}:
            raise ValueError('CV groups overlap')
        result.append((fit, score))
    return result


def _office_check(directory, artifact):
    from monitor.ml.office_check import load_office_smoke

    result = {}
    for capture in load_office_smoke(directory):
        windows = capture['windows']
        scores = artifact.predict_scores([[row[name] for name in FEATURE_NAMES] for row in windows])
        result[capture['application']] = dict(windows=len(windows),
                                              nonempty_windows=sum(row['total'] > 0 for row in windows),
                                              flagged_windows=int((scores >= artifact.metadata['threshold']).sum()),
                                              maximum_score=float(scores.max()))
    return dict(results=result, source_manifest_sha256=sha256(Path(directory) / 'manifest.json'),
                training_admitted=False, used_for_selection=False, already_seen_historical_holdout=True)


def compare(data, output, *, candidates=None, n_estimators=200, early_stopping_rounds=20,
            seed=20261208, office_directory=None, progress=None):
    import numpy as np
    from sklearn.metrics import log_loss

    output = Path(output).resolve()
    if output.exists():
        raise FileExistsError(output)
    for source in (data.provenance.get('dataset'), office_directory):
        if source and output.is_relative_to(Path(source).resolve()):
            raise ValueError('Experiment output cannot be inside an immutable input directory')
    split = validate_dataset(data)
    candidates = tuple(default_candidates(data.profile) if candidates is None else candidates)
    _validate_candidates(candidates, data.feature_names, n_estimators, early_stopping_rounds, seed)
    if {c.algorithm for c in candidates} != {'random_forest', 'xgboost'}:
        raise ValueError('A comparison must include both algorithms')
    if office_directory and data.profile != PROFILE:
        raise ValueError('Office windows are incompatible with static PE models')
    if office_directory and any(r.cohort in {'word_processor', 'spreadsheet'}
                                for r in data.rows if r.partition in ('train', 'validation')):
        raise ValueError('Office family was already used for training/selection')
    native = data.profile == PROFILE
    budget = 0. if native else .01
    matrix = np.asarray([row.features for row in data.rows], dtype=np.float32)
    target = np.asarray([row.label for row in data.rows])
    train, val, test = (split[name] for name in ('train', 'validation', 'test'))
    folds = [(train, val)] if native else _grouped_cv(data, train, seed)
    summaries, fitted, ranks = [], {}, []
    for index, candidate in enumerate(candidates):
        if progress:
            progress(f'Fitting candidate {index + 1}/{len(candidates)}: {candidate.algorithm}, excluded={candidate.excluded_features}')
        started, results = time.perf_counter(), []
        for fold_number, (fit, score) in enumerate(folds):
            model, mask, rounds = _fit(data, matrix, target, fit, candidate, n_estimators, seed,
                                       validation=score, early=early_stopping_rounds)
            scores = model.predict_proba(matrix[score][:, mask])[:, 1].astype(np.float32)
            threshold = budget_threshold(target[score], scores, budget)
            evaluation = _evaluate(data, score, scores, threshold)
            loss = float(log_loss(target[score], scores.astype(float), labels=[0, 1]))
            results.append(dict(fold=fold_number, trees=rounds, threshold=threshold, metrics=evaluation, log_loss=loss))
        if native:
            fitted[index] = (model, mask, rounds)
            rank = (evaluation['capture']['recall'], evaluation['recall'], -loss, -index)
        else:
            rank = (float(np.mean([r['metrics']['recall'] for r in results])),
                    float(np.mean([r['metrics']['average_precision'] for r in results])),
                    -float(np.mean([r['log_loss'] for r in results])), -index)
        ranks.append(rank)
        summaries.append(dict(index=index, **asdict(candidate), folds=results, selection_rank=list(rank),
                              fit_seconds=time.perf_counter() - started))

    finalists = {algorithm: max((i for i, c in enumerate(candidates) if c.algorithm == algorithm), key=lambda i: ranks[i])
                 for algorithm in ('random_forest', 'xgboost')}
    winner = max(finalists.values(), key=lambda i: ranks[i])
    # Freeze algorithm and hyperparameters BEFORE any test scoring or Office evaluation.
    selected_algorithm = candidates[winner].algorithm
    frozen = {}
    for algorithm, index in finalists.items():
        candidate = candidates[index]
        if native:
            model, mask, rounds = fitted[index]
        else:
            trees = int(np.median([r['trees'] for r in summaries[index]['folds']]))
            model, mask, rounds = _fit(data, matrix, target, train, candidate, trees, seed)
        scores = model.predict_proba(matrix[val][:, mask])[:, 1].astype(np.float32)
        threshold = budget_threshold(target[val], scores, budget)
        frozen[algorithm] = (index, model, mask, rounds, threshold, scores)

    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=f'.{output.name}.training-', dir=output.parent) as temporary:
        stage = Path(temporary) / 'artifact'
        stage.mkdir()
        report = dict(format_version=1, feature_profile=data.profile, feature_names=list(data.feature_names), seed=seed,
                      created_at=datetime.now(timezone.utc).isoformat(), live_enabled=False, promotion_ready=False,
                      selected_algorithm=selected_algorithm, selected_candidate_index=winner,
                      selection_basis='validation capture recall, window recall, log loss' if native
                      else 'training-only grouped CV: mean recall at FPR budget, mean average precision, mean log loss',
                      empirical_false_positive_budget=budget, threshold_source='validation only',
                      weighting='equal base weight per fit capture/pattern, then positive-class ratio from fit rows only',
                      candidates=summaries, finalists={},
                      versions={package: importlib.metadata.version(package) for package in ('numpy', 'scikit-learn', 'xgboost-cpu')},
                      source_provenance=data.provenance,
                      code_sha256={name: sha256(Path(__file__).parent / name) for name in
                                   ('benchmark.py', 'benchmark_data.py', 'model_artifact.py', 'native.py', 'train.py')},
                      limitations=['Offline comparison; no production or global optimality claim.',
                                   'Hyperparameters and threshold selected without test scores; both finalist test results are descriptive.',
                                   'No independent multi-host prospective deployment test.',
                                   *(['Positive windows are controlled simulations, not captured live ransomware.',
                                      'Existing native test and Office holdouts were examined in previous experiments.',
                                      'Overlapping windows are correlated; capture counts matter more than raw window counts.'] if native else
                                     ['Source labels mean malicious/benign; ransomware family labels are not independently verified.',
                                      'No time, machine or malware-family split is possible with the provided metadata.',
                                      'Identical float32 patterns are grouped; near-duplicate or family similarity can remain.'])])
        for algorithm, (index, model, mask, rounds, threshold, val_scores) in frozen.items():
            path = stage / algorithm
            metadata = save_artifact(model, path, algorithm=algorithm, profile=data.profile, feature_names=data.feature_names,
                                     selected_features=[data.feature_names[i] for i in mask], threshold=threshold)
            restored = load_artifact(path, expected_profile=data.profile, feature_names=data.feature_names)
            original_scores = model.predict_proba(matrix[test][:, mask])[:, 1].astype(np.float32)
            started = time.perf_counter()
            scores = restored.predict_scores(matrix[test])
            prediction_seconds = time.perf_counter() - started
            error = float(np.max(np.abs(scores.astype(float) - original_scores.astype(float))))
            if error != 0 or not np.array_equal(scores >= threshold, original_scores >= threshold):
                raise RuntimeError('Artifact reload changed predictions')
            result = dict(candidate_index=index, parameters=candidates[index].parameters, selected_features=metadata['selected_features'],
                          trees=rounds, threshold=threshold, model_sha256=metadata['model_sha256'],
                          model_bytes=(path / 'model.json').stat().st_size, reload_max_error=error,
                          test_scoring_seconds=prediction_seconds, validation=_evaluate(data, val, val_scores, threshold),
                          test=_evaluate(data, test, scores, threshold))
            if native:
                nonempty = [j for j, i in enumerate(test) if data.rows[i].features[0] > 0]
                result['test_nonempty'] = _evaluate(data, [test[j] for j in nonempty], scores[nonempty], threshold)
            result['feature_importance'] = dict(zip(metadata['selected_features'], map(float, model.feature_importances_)))
            if office_directory:
                result['office'] = _office_check(office_directory, restored)
            report['finalists'][algorithm] = result
            write_json(stage / f'{algorithm}-test-predictions.json',
                       [dict(row_id=data.rows[i].row_id, group=data.rows[i].group, label=data.rows[i].label,
                             score=float(score), prediction=int(score >= threshold)) for i, score in zip(test, scores)])
        write_json(stage / 'splits.json', {name: [dict(row_id=data.rows[i].row_id, group=data.rows[i].group,
                                                       cohort=data.rows[i].cohort, label=data.rows[i].label) for i in indices]
                                          for name, indices in split.items()})
        if not native:
            write_json(stage / 'cv-splits.json', [dict(fit_rows=[data.rows[i].row_id for i in fit],
                                                       score_rows=[data.rows[i].row_id for i in score],
                                                       fit_groups=sorted({data.rows[i].group for i in fit}),
                                                       score_groups=sorted({data.rows[i].group for i in score})) for fit, score in folds])
        report['split_summary'] = {name: dict(rows=len(indices), groups=len({data.rows[i].group for i in indices}),
                                            positive=sum(data.rows[i].label for i in indices)) for name, indices in split.items()}
        write_json(stage / 'report.json', report)
        write_json(stage / 'manifest.json', dict(files={p.relative_to(stage).as_posix(): sha256(p)
                                                        for p in sorted(stage.rglob('*')) if p.is_file()}))
        if output.exists():
            raise FileExistsError(output)
        stage.rename(output)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--profile', required=True, choices=['native', 'static-pe'])
    parser.add_argument('--dataset', required=True, type=Path)
    parser.add_argument('--output', required=True, type=Path)
    parser.add_argument('--office', type=Path)
    parser.add_argument('--estimators', type=int, default=200)
    parser.add_argument('--seed', type=int, default=20261208)
    args = parser.parse_args()
    for source in (args.dataset, args.office):
        if source and args.output.resolve().is_relative_to(source.resolve()):
            raise ValueError('Experiment output cannot be inside an immutable input directory')
    data = load_native_data(args.dataset) if args.profile == 'native' else load_pe(args.dataset, seed=args.seed)
    print(f'Loaded {len(data.rows)} rows for {data.profile}', flush=True)
    report = compare(data, args.output, seed=args.seed, n_estimators=args.estimators, office_directory=args.office,
                     progress=lambda message: print(message, flush=True))
    print(json.dumps(dict(selected=report['selected_algorithm'], output=str(args.output),
                          test=report['finalists'][report['selected_algorithm']]['test'])), flush=True)


if __name__ == '__main__':
    main()
