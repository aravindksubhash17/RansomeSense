"""Reproducible offline XGBoost experiment; never enables live ML scoring."""
import argparse
from collections import Counter
import csv
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import importlib.metadata
import json
import math
from pathlib import Path
import platform
import tempfile

from .data import FEATURE_NAMES, FEATURE_PROFILE, WINDOW_SECONDS, load_dataset, sha256_file, split_captures


@dataclass(frozen=True)
class TrainingConfig:
    seed: int = 20261207
    n_estimators: int = 400
    max_depth: int = 3
    learning_rate: float = .05
    min_child_weight: float = 5
    early_stopping_rounds: int = 30
    n_jobs: int = 2
    max_validation_fpr: float = .05


def choose_threshold(labels, probabilities, max_fpr=.05):
    """Maximize validation recall within an empirical FPR budget.

    Ties prefer precision, then the higher threshold. The all-negative
    threshold is a finite nextafter(max_score) value, so JSON stays valid.
    """
    labels, probabilities = list(labels), list(probabilities)
    if (len(labels) != len(probabilities) or set(labels) != {0, 1}
            or not math.isfinite(max_fpr) or not 0 <= max_fpr <= 1
            or any(not math.isfinite(p) or not 0 <= p <= 1 for p in probabilities)):
        raise ValueError('Validation needs both classes, finite probabilities, and FPR budget in [0,1]')
    negatives = labels.count(0)
    positives = labels.count(1)
    buckets = {}
    for label, score in zip(labels, probabilities):
        bucket = buckets.setdefault(float(score), [0, 0])
        bucket[label] += 1
    best = (0., 0., math.nextafter(max(probabilities), math.inf))
    tp = fp = 0
    for threshold in sorted(buckets, reverse=True):
        n, p = buckets[threshold]
        tp += p
        fp += n
        if fp / negatives <= max_fpr:
            best = max(best, (tp / positives, tp / (tp+fp), threshold))
    return best[2]


def _metrics(labels, probabilities, threshold):
    from sklearn.metrics import average_precision_score, roc_auc_score
    y = [int(v) for v in labels]
    scores = [float(v) for v in probabilities]
    pairs = Counter((truth, int(score >= threshold)) for truth, score in zip(y, scores))
    tn, fp, fn, tp = (pairs[0,0], pairs[0,1], pairs[1,0], pairs[1,1])
    precision = tp/(tp+fp) if tp+fp else 0.
    recall = tp/(tp+fn) if tp+fn else 0.
    fpr = fp/(fp+tn) if fp+tn else None
    return dict(rows=len(y), benign=tn+fp, ransomware=tp+fn,
                confusion_matrix=[[tn,fp],[fn,tp]], precision=precision, recall=recall,
                f1=2*precision*recall/(precision+recall) if precision+recall else 0.,
                false_positive_rate=fpr, accuracy=(tp+tn)/len(y),
                roc_auc=float(roc_auc_score(y,scores)) if len(set(y))==2 else None,
                average_precision=float(average_precision_score(y,scores)) if len(set(y))==2 else None)


def _validate(samples, split):
    if set(split) != {'train','validation','test'}:
        raise ValueError('Exactly train, validation, and test splits are required')
    indices = [i for values in split.values() for i in values]
    if any(type(i) is not int for i in indices) or sorted(indices) != list(range(len(samples))):
        raise ValueError('Splits must partition every row exactly once')
    owners = {}
    labels = {}
    for name, values in split.items():
        if {samples[i].label for i in values} != {0,1}:
            raise ValueError('Each split must contain both capture classes')
        for i in values:
            s = samples[i]
            if s.group_id in owners and owners[s.group_id] != name:
                raise ValueError('A capture appears in multiple splits')
            if s.group_id in labels and labels[s.group_id] != s.label:
                raise ValueError('A capture has conflicting labels')
            owners[s.group_id], labels[s.group_id] = name, s.label
            if len(s.features) != len(FEATURE_NAMES) or any(type(v) is not int or not 0<=v<=1_000_000_000 for v in s.features):
                raise ValueError('Features must follow the versioned finite nonnegative count schema')


def _write_json(path, value):
    path.write_text(json.dumps(value, indent=2, allow_nan=False)+'\n', encoding='utf-8')


def train(samples, split, output: Path, provenance, config=TrainingConfig()):
    """Publish a complete verified experiment, leaving no partial final run."""
    output = Path(output).resolve()
    if output.exists():
        raise FileExistsError(f'Experiment already exists: {output}')
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=f'.{output.name}.training-', dir=output.parent) as temporary:
        owned = Path(temporary).resolve()
        # Cleanup is confined to this newly created, owned sibling directory.
        if owned.parent != output.parent:
            raise RuntimeError('Staging directory escaped the output parent')
        stage = owned/'artifact'
        report = _train_to_directory(samples,split,stage,provenance,config)
        if output.exists():
            raise FileExistsError(f'Experiment appeared during training: {output}')
        # On the supported Windows host rename refuses an existing destination.
        # Concurrent completed runs are also nonempty and cannot be replaced.
        stage.rename(output)
        return report


def _train_to_directory(samples, split, output, provenance, config):
    import numpy as np
    import xgboost as xgb
    _validate(samples, split)
    if (not 1 <= config.n_jobs <= 8 or not 1 <= config.n_estimators <= 10000
            or not 1 <= config.max_depth <= 12 or not 0 < config.learning_rate <= 1
            or not 1 <= config.early_stopping_rounds <= config.n_estimators
            or not math.isfinite(config.min_child_weight) or config.min_child_weight < 0
            or not math.isfinite(config.max_validation_fpr) or not 0 <= config.max_validation_fpr <= 1):
        raise ValueError('Invalid bounded training configuration')
    output = Path(output)
    output.mkdir(parents=True, exist_ok=False)  # Never overwrite an earlier experiment.
    matrix = np.asarray([s.features for s in samples], dtype=np.float64)
    targets = np.asarray([s.label for s in samples], dtype=np.int32)
    training, validation, testing = (split[k] for k in ('train','validation','test'))
    # Equal total influence per training capture, plus training-only class balancing.
    counts = Counter(samples[i].group_id for i in training)
    weights = np.asarray([len(training)/(len(counts)*counts[samples[i].group_id]) for i in training])
    class_weight = float(weights[targets[training]==0].sum()/weights[targets[training]==1].sum())
    params = dict(n_estimators=config.n_estimators, max_depth=config.max_depth,
                  learning_rate=config.learning_rate, min_child_weight=config.min_child_weight,
                  subsample=.8, colsample_bytree=.9, reg_lambda=1.,
                  scale_pos_weight=class_weight, random_state=config.seed, n_jobs=config.n_jobs,
                  tree_method='hist', device='cpu', objective='binary:logistic', eval_metric='logloss')
    stop = xgb.callback.EarlyStopping(rounds=config.early_stopping_rounds,
                                     metric_name='logloss', data_name='validation_0', save_best=True)
    model = xgb.XGBClassifier(**params, callbacks=[stop])
    model.fit(matrix[training], targets[training], sample_weight=weights,
              eval_set=[(matrix[validation],targets[validation])], verbose=False)
    validation_scores = model.predict_proba(matrix[validation])[:,1].astype(float)
    threshold = choose_threshold(targets[validation].tolist(), validation_scores.tolist(), config.max_validation_fpr)
    # Test is first scored only after fitting and threshold selection are finished.
    test_scores = model.predict_proba(matrix[testing])[:,1].astype(float)
    model_path = output/'model.json'
    model.save_model(model_path)
    restored = xgb.XGBClassifier()
    restored.load_model(model_path)
    restored_scores = restored.predict_proba(matrix[testing])[:,1].astype(float)
    error = float(np.max(np.abs(restored_scores-test_scores)))
    if error > 1e-7:
        raise RuntimeError('Saved model predictions failed reload verification')
    assignments = {name: sorted({samples[i].group_id for i in values}) for name, values in split.items()}
    per_capture = {}
    for i, score in zip(testing, test_scores):
        s = samples[i]
        record = per_capture.setdefault(s.group_id, dict(label=s.label, max_probability=0., windows=0, positive_windows=0))
        record['max_probability'] = max(record['max_probability'],float(score))
        record['windows'] += 1
        record['positive_windows'] += int(score >= threshold)
    train_vectors = {samples[i].features for i in training}
    val_vectors = {samples[i].features for i in validation}
    train_prevalence = float(targets[training].mean())
    group_labels = {s.group_id:s.label for s in samples}
    dataset_summary = dict(groups=len(group_labels), benign_groups=sum(v==0 for v in group_labels.values()),
                           ransomware_groups=sum(v==1 for v in group_labels.values()))
    report = dict(
        artifact_version=1, model_type='XGBoost binary classifier', feature_profile=FEATURE_PROFILE,
        feature_names=list(FEATURE_NAMES), window_seconds=WINDOW_SECONDS, live_compatible=False,
        status='offline_research_only', created_at=datetime.now(timezone.utc).isoformat(),
        dataset_summary=dataset_summary,
        label_definition='Published benign/ransomware capture label inherited by active mutation windows; not verified per-window attack labels.',
        limitations=[
            'Kernel IRP counts differ from watchdog notifications; this model cannot be used by the live agent as-is.',
            'Capture-level weak labels include background activity and may mark inactive attack windows positive.',
            'Run-disjoint split is not a family-disjoint or future-time evaluation; family labels are unavailable here.',
            f'This run contains {dataset_summary["ransomware_groups"]} ransomware and {dataset_summary["benign_groups"]} benign capture groups; broad target-domain validation is still required.',
            'Only active mutation windows are scored. Buffer entropy, opens, process names and raw paths are not features.',
            'Empirical validation FPR is not a deployment guarantee; local false alarms and calibration are unmeasured.',
        ],
        config=asdict(config), fitted_parameters=params, weighting='equal total training weight per capture; training-only class ratio',
        threshold=threshold, threshold_selection='maximum validation recall within empirical FPR budget; ties precision then higher threshold',
        best_iteration=int(model.best_iteration), best_validation_logloss=float(model.best_score),
        partitions={name:dict(rows=len(values),captures=len(assignments[name]),
                              benign=sum(samples[i].label==0 for i in values), ransomware=sum(samples[i].label==1 for i in values))
                    for name, values in split.items()},
        validation=_metrics(targets[validation], validation_scores, threshold),
        test=_metrics(targets[testing],test_scores,threshold),
        test_capture_any_positive=_metrics([r['label'] for r in per_capture.values()],
                                          [r['max_probability'] for r in per_capture.values()],threshold),
        constant_baseline_test=_metrics(targets[testing],[train_prevalence]*len(testing),.5),
        overlap_audit=dict(duplicate_capture_content_allowed=False,
                           validation_vectors_seen_in_train=sum(samples[i].features in train_vectors for i in validation),
                           test_vectors_seen_in_train_or_validation=sum(samples[i].features in train_vectors|val_vectors for i in testing),
                           interpretation='Identical aggregate count vectors can occur legitimately across independent captures. They are retained and disclosed.'),
        feature_importance=dict(zip(FEATURE_NAMES,map(float,model.feature_importances_))),
        model_sha256=sha256_file(model_path), reload_max_abs_error=error,
        versions=dict(xgboost=xgb.__version__, **{name:importlib.metadata.version(name) for name in ('scikit-learn','numpy','scipy')}),
        python=platform.python_version(), provenance_manifest_sha256=provenance.get('manifest_sha256'))
    _write_json(output/'source-manifest.json', provenance)
    _write_json(output/'splits.json', assignments)
    _write_json(output/'test-captures.json', per_capture)
    _write_json(output/'training-history.json', model.evals_result())
    with (output/'features.csv').open('w', newline='', encoding='utf-8') as stream:
        writer = csv.writer(stream)
        writer.writerow(['group_id','label','window','partition',*FEATURE_NAMES])
        for name, indices in split.items():
            for i in indices:
                s = samples[i]
                writer.writerow([s.group_id,s.label,s.window,name,*s.features])
    with (output/'test-predictions.csv').open('w', newline='', encoding='utf-8') as stream:
        writer = csv.writer(stream)
        writer.writerow(['group_id','window','label','probability','prediction'])
        for i, score in zip(testing,test_scores):
            s = samples[i]
            writer.writerow([s.group_id,s.window,s.label,float(score),int(score>=threshold)])
    _write_json(output/'metadata.json', report)  # Completion marker written last.
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--manifest', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--seed', type=int, default=20261207)
    args = parser.parse_args()
    print('Validating source hashes and aggregating IRP text logs...',flush=True)
    samples, provenance = load_dataset(args.manifest)
    print(f'{len(samples)} active windows from {len(set(s.group_id for s in samples))} captures',flush=True)
    result = train(samples,split_captures(samples,args.seed),args.output,provenance,TrainingConfig(seed=args.seed))
    print(json.dumps(dict(output=str(args.output),live_compatible=False,threshold=result['threshold'],
                          best_iteration=result['best_iteration'],test=result['test']),indent=2),flush=True)


if __name__ == '__main__':
    main()
