"""CPU-bounded behavioral ensemble. JSON artifacts only; no pickle loading.

Training and inference share the 15-feature collector contract. Models are
experimental: thresholds are validation-selected, never a malware probability.
"""
import argparse
from collections import OrderedDict
import hashlib
import json
import math
from pathlib import Path
import threading
import time
import warnings
import os
import tempfile

from monitor.dataset.schema import FEATURE_NAMES, PROFILE

VERSION = 'hybrid_behavior_v1'
COLPR_VERSION = 'hybrid_behavior_colpr_v1'
FILES = ('xgboost.json', 'forest.json', 'autoencoder.json')


def digest(path):
    with Path(path).open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def write_json(path, value):
    path = Path(path)
    content = json.dumps(value, indent=2, allow_nan=False) + '\n'
    with tempfile.NamedTemporaryFile(mode='w', encoding='utf-8',dir=path.parent,delete=False,suffix='.tmp') as stream:
        temporary = Path(stream.name)
        try:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        except BaseException:
            stream.close()
            temporary.unlink(missing_ok=True)
            raise
    try:
        os.replace(temporary,path)
    finally:
        temporary.unlink(missing_ok=True)


def fuse(rule_score, xgb, forest, anomaly, colpr=False):
    reasons = []
    if rule_score >= 40:
        reasons.append('behavioral_rules')
    if xgb and forest:
        reasons.append('supervised_agreement')
    if anomaly and (xgb or forest):
        reasons.append('supervised_and_anomaly')
    if colpr and (xgb or forest):
        reasons.append('contrastive_and_supervised')
    risk = max(rule_score, 70 if xgb and forest else 50 if (anomaly or colpr) and (xgb or forest) else 0)
    return dict(alert=bool(reasons), score=risk, reasons=reasons,
                severity='high' if risk >= 70 else 'elevated' if risk >= 40 else 'low')


def feature_matrix(rows):
    import numpy as np
    from monitor.ml.native import NULLABLE
    values = []
    for row in rows:
        vector = []
        for name in FEATURE_NAMES:
            value = row[name]
            if value is None and name in NULLABLE:
                value = 0.
            if type(value) not in (int, float) or not math.isfinite(value) or not 0 <= value <= 1e12:
                raise ValueError(f'Invalid hybrid feature: {name}')
            vector.append(value)
        values.append(vector)
    return np.asarray(values, dtype=np.float32).reshape(-1, len(FEATURE_NAMES))


def calibration_threshold(scores, false_positive_budget=.01):
    import numpy as np
    if not len(scores) or not 0 <= false_positive_budget <= .1:
        raise ValueError('Calibration needs benign validation samples and a bounded FPR budget')
    ordered = np.sort(np.asarray(scores, dtype=np.float64))
    # Strictly exceed the largest score that must remain negative, including ties.
    index = len(ordered) - math.floor(len(ordered) * false_positive_budget) - 1
    return float(np.nextafter(ordered[max(0, index)], np.inf))


def _ae_scores(payload, matrix):
    import numpy as np
    x = (np.log1p(matrix.astype(float)) - np.asarray(payload['mean'])) / np.asarray(payload['scale'])
    predicted = x
    for i, layer in enumerate(payload['layers']):
        predicted = predicted @ np.asarray(layer['weights']) + np.asarray(layer['bias'])
        if i < len(payload['layers']) - 1:
            predicted = np.maximum(predicted, 0)
    return np.mean((predicted-x)**2, axis=1)


def train_bundle(data, destination, *, trees=64, epochs=250, seed=20261208, colpr=False):
    import numpy as np
    from sklearn.ensemble import RandomForestClassifier
    from sklearn.neural_network import MLPRegressor
    from sklearn.exceptions import ConvergenceWarning
    from threadpoolctl import threadpool_limits
    from xgboost import XGBClassifier
    from monitor.ml.benchmark_data import validate_dataset

    if data.profile != PROFILE or not 4 <= trees <= 128 or not 10 <= epochs <= 500:
        raise ValueError('Use native behavioral data and bounded training settings')
    split = validate_dataset(data)
    matrix = feature_matrix([dict(zip(FEATURE_NAMES, r.features)) for r in data.rows])
    labels = np.asarray([r.label for r in data.rows])
    # Inactive windows never reach live inference, so they cannot dilute calibration.
    train = [i for i in split['train'] if matrix[i, 0] > 0]
    valid = [i for i in split['validation'] if matrix[i, 0] > 0 and labels[i] == 0]
    benign = [i for i in train if labels[i] == 0]
    if len(benign) < 5 or not valid or set(labels[train]) != {0, 1}:
        raise ValueError('Need active benign training/validation and both training classes')
    root = Path(destination)
    root.mkdir(parents=True, exist_ok=False)
    with threadpool_limits(limits=1):
        forest = RandomForestClassifier(n_estimators=trees, max_depth=6, min_samples_leaf=2,
                                        class_weight='balanced', n_jobs=1, random_state=seed)
        xgb = XGBClassifier(n_estimators=trees, max_depth=3, learning_rate=.1,
                            tree_method='hist', n_jobs=1, random_state=seed,
                            scale_pos_weight=len(benign)/max(1, sum(labels[train])))
        for model in (forest, xgb):
            model.fit(matrix[train], labels[train])
        transformed = np.log1p(matrix[benign].astype(float))
        mean, scale = transformed.mean(axis=0), transformed.std(axis=0)
        scale[scale < .1] = 1.
        standardized = (transformed-mean)/scale
        ae = MLPRegressor(hidden_layer_sizes=(16, 6, 16), activation='relu', solver='adam',
                          max_iter=epochs, batch_size=min(64, len(benign)), random_state=seed,
                          learning_rate_init=.005, tol=.0001)
        with warnings.catch_warnings(record=True) as training_warnings:
            warnings.simplefilter('always', ConvergenceWarning)
            ae.fit(standardized, standardized)
        ae_converged = not any(issubclass(w.category,ConvergenceWarning) for w in training_warnings)
        auto = dict(mean=mean.tolist(), scale=scale.tolist(), activation='relu',
                    layers=[dict(weights=w.tolist(), bias=b.tolist()) for w, b in zip(ae.coefs_, ae.intercepts_)])
        thresholds = dict(xgboost=calibration_threshold(xgb.predict_proba(matrix[valid])[:, 1]),
                          random_forest=calibration_threshold(forest.predict_proba(matrix[valid])[:, 1]),
                          autoencoder=calibration_threshold(_ae_scores(auto, matrix[valid])))
        xgb.save_model(root/'xgboost.json')
        exported = []
        for estimator in forest.estimators_:
            t = estimator.tree_
            probabilities = t.value[:, 0, 1] / t.value[:, 0, :].sum(axis=1)
            exported.append(dict(children_left=t.children_left.tolist(), children_right=t.children_right.tolist(),
                                 children_default=np.where(t.missing_go_to_left, t.children_left, t.children_right).tolist(),
                                 features=t.feature.tolist(), thresholds=t.threshold.tolist(),
                                 values=(probabilities[:, None]/trees).tolist(),
                                 node_sample_weight=t.weighted_n_node_samples.tolist()))
        write_json(root/'forest.json', dict(trees=exported))
        write_json(root/'autoencoder.json', auto)
        files = FILES
        if colpr:
            from monitor.ml.colpr import train_colpr
            contrastive = train_colpr(data, seed=seed)
            write_json(root/'colpr.json', contrastive)
            thresholds['colpr_inspired'] = contrastive['threshold']
            files += ('colpr.json',)
        metadata = dict(version=COLPR_VERSION if colpr else VERSION, feature_profile=PROFILE, feature_names=list(FEATURE_NAMES),
                        thresholds=thresholds, files={name:digest(root/name) for name in files},
                        seed=seed, trees=trees, inference_threads=1,
                        calibration='benign active validation windows; <=1% empirical FPR per model',
                        autoencoder_training='active benign train partition only',
                        autoencoder_converged=ae_converged, autoencoder_iterations=int(ae.n_iter_),
                        train_rows=len(train), autoencoder_train_rows=len(benign), calibration_rows=len(valid),
                        test_used_for_training=False, provenance=data.provenance,
                        limitations='Controlled simulations and limited benign applications; not real malware certification')
        write_json(root/'manifest.json', metadata)
        # Verify persisted models, including RF probability and SHAP tree conventions.
        restored = HybridEngine(root)
        actual = restored.predict_matrix(matrix[train[:10]])
        if not np.allclose(actual['random_forest'], forest.predict_proba(matrix[train[:10]])[:, 1], atol=1e-6):
            raise ValueError('Forest export changed predictions')
    return metadata


class HybridEngine:
    def __init__(self, directory):
        import numpy as np
        import shap
        from xgboost import XGBClassifier
        from threadpoolctl import threadpool_limits
        root = Path(directory)
        self.metadata = json.loads((root/'manifest.json').read_text(encoding='utf-8'))
        meta = self.metadata
        with_colpr = meta.get('version') == COLPR_VERSION
        files = FILES + (('colpr.json',) if with_colpr else ())
        self.model_names = ('xgboost','random_forest','autoencoder') + (('colpr_inspired',) if with_colpr else ())
        if (meta.get('version') not in (VERSION, COLPR_VERSION) or meta.get('feature_profile') != PROFILE
                or meta.get('feature_names') != list(FEATURE_NAMES) or set(meta.get('files', {})) != set(files)):
            raise ValueError('Invalid hybrid feature contract')
        for name in files:
            if (root/name).stat().st_size > 20_000_000 or digest(root/name) != meta['files'][name]:
                raise ValueError('Hybrid artifact size/hash mismatch')
        if (set(meta.get('thresholds', {})) != set(self.model_names)
                or any(type(v) not in (int, float) or not math.isfinite(v) or v < 0 for v in meta['thresholds'].values())):
            raise ValueError('Invalid calibration thresholds')
        # Dedicated monitoring process: keep BLAS/OpenMP bounded for its lifetime.
        self.thread_limit = threadpool_limits(limits=1)
        self.xgb = XGBClassifier(n_jobs=1)
        self.xgb.load_model(root/'xgboost.json')
        self.xgb.set_params(n_jobs=1)
        if self.xgb.n_features_in_ != len(FEATURE_NAMES) or list(self.xgb.classes_) != [0, 1]:
            raise ValueError('XGBoost feature contract mismatch')
        forest = json.loads((root/'forest.json').read_text(encoding='utf-8'))
        if not 1 <= len(forest['trees']) <= 128:
            raise ValueError('Invalid forest size')
        self.trees = []
        for raw in forest['trees']:
            tree = {k:np.asarray(v, dtype=np.int32 if k in ('children_left','children_right','children_default','features') else float)
                    for k, v in raw.items()}
            _validate_tree(tree)
            self.trees.append(tree)
        self.auto = json.loads((root/'autoencoder.json').read_text(encoding='utf-8'))
        _validate_autoencoder(self.auto)
        self.colpr = None
        if with_colpr:
            from monitor.ml.colpr import ContrastiveModel
            self.colpr = ContrastiveModel(json.loads((root/'colpr.json').read_text(encoding='utf-8')))
            if self.colpr.threshold != meta['thresholds']['colpr_inspired']:
                raise ValueError('Contrastive threshold differs from manifest')
        self.explainers = dict(xgboost=shap.TreeExplainer(self.xgb, feature_perturbation='tree_path_dependent'),
                              random_forest=shap.TreeExplainer(dict(trees=self.trees, internal_dtype=np.float64,
                                input_dtype=np.float32, objective='binary_crossentropy', tree_output='probability'),
                                feature_perturbation='tree_path_dependent'))
        self.version = digest(root/'manifest.json')[:16]
        self.cache = OrderedDict()
        self.lock = threading.RLock()

    def predict_matrix(self, matrix):
        import numpy as np
        total = np.zeros(len(matrix))
        for tree in self.trees:
            nodes = np.zeros(len(matrix), dtype=int)
            active = tree['children_left'][nodes] >= 0
            while active.any():
                indices = np.flatnonzero(active)
                at = nodes[indices]
                left = matrix[indices, tree['features'][at]] <= tree['thresholds'][at]
                nodes[indices] = np.where(left, tree['children_left'][at], tree['children_right'][at])
                active = tree['children_left'][nodes] >= 0
            total += tree['values'][nodes, 0]
        scores = dict(xgboost=self.xgb.predict_proba(matrix)[:, 1], random_forest=total,
                      autoencoder=_ae_scores(self.auto, matrix))
        if self.colpr:
            scores['colpr_inspired'] = self.colpr.predict(matrix)
        return scores

    def _explain(self, matrix):
        import numpy as np
        key = matrix.tobytes()
        if key in self.cache:
            self.cache.move_to_end(key)
            return self.cache[key]
        explanations = {}
        for name, explainer in self.explainers.items():
            values = np.asarray(explainer.shap_values(matrix, check_additivity=True)).reshape(-1)
            if len(values) != len(FEATURE_NAMES) or not np.isfinite(values).all():
                raise ValueError('Invalid SHAP output')
            explanations[name] = dict(method='TreeSHAP',
                units='log_odds' if name == 'xgboost' else 'probability',
                base_value=float(np.asarray(explainer.expected_value).reshape(-1)[0]),
                features=[dict(feature=n, value=float(matrix[0, i]), contribution=float(values[i]))
                          for i, n in enumerate(FEATURE_NAMES)])
        self.cache[key] = explanations
        if len(self.cache) > 128:
            self.cache.popitem(last=False)
        return explanations

    def evaluate(self, features, *, rule_score=0, explain=True):
        if not features.get('total'):
            return dict(status='idle', models={}, **fuse(rule_score, False, False, False))
        started, cpu = time.perf_counter(), time.thread_time()
        with self.lock:
            matrix = feature_matrix([features])
            scores = self.predict_matrix(matrix)
            models = {name:dict(score=float(values[0]), threshold=self.metadata['thresholds'][name],
                               flagged=bool(float(values[0]) >= self.metadata['thresholds'][name]))
                      for name, values in scores.items()}
            decision = fuse(rule_score, *(models[n]['flagged'] for n in ('xgboost','random_forest','autoencoder')),
                            colpr=models.get('colpr_inspired', {}).get('flagged', False))
            if self.colpr:
                from monitor.ml.colpr import METHOD
                models['colpr_inspired']['method'] = METHOD
            if explain and (decision['alert'] or any(models[n]['flagged'] for n in ('xgboost', 'random_forest'))):
                try:
                    for name, explanation in self._explain(matrix).items():
                        models[name]['explanation'] = explanation
                except Exception as error:
                    # Explanations must never suppress an otherwise valid detection.
                    for name in ('xgboost', 'random_forest'):
                        models[name]['explanation_error'] = type(error).__name__
        return dict(status='ready', version=self.version, models=models, **decision,
                    inference_ms=(time.perf_counter()-started)*1000,
                    cpu_ms=(time.thread_time()-cpu)*1000)


def _validate_tree(tree):
    import numpy as np
    required = {'children_left','children_right','children_default','features','thresholds','values','node_sample_weight'}
    if set(tree) != required:
        raise ValueError('Invalid forest fields')
    size = len(tree['features'])
    if (not 1 <= size <= 255 or any(len(v) != size for v in tree.values())
            or tree['values'].shape != (size, 1) or any(not np.isfinite(v).all() for v in tree.values())
            or (tree['node_sample_weight'] <= 0).any()):
        raise ValueError('Invalid tree dimensions or values')
    seen, pending = set(), [0]
    while pending:
        at = pending.pop()
        if not 0 <= at < size or at in seen:
            raise ValueError('Invalid tree topology')
        seen.add(at)
        left, right = tree['children_left'][at], tree['children_right'][at]
        if left == -1 and right == -1:
            continue
        if not 0 <= tree['features'][at] < len(FEATURE_NAMES) or tree['children_default'][at] not in (left,right):
            raise ValueError('Invalid tree feature')
        pending.extend((int(left), int(right)))
    if len(seen) != size:
        raise ValueError('Unreachable tree nodes')


def _validate_autoencoder(payload):
    import numpy as np
    if payload.get('activation') != 'relu' or len(payload['layers']) != 4:
        raise ValueError('Invalid autoencoder architecture')
    for name in ('mean', 'scale'):
        values = np.asarray(payload[name])
        if values.shape != (15,) or not np.isfinite(values).all():
            raise ValueError('Invalid autoencoder preprocessing')
    if (np.asarray(payload['scale']) <= 0).any():
        raise ValueError('Invalid autoencoder scale')
    for layer, source, target in zip(payload['layers'], (15,16,6,16), (16,6,16,15)):
        w, b = np.asarray(layer['weights']), np.asarray(layer['bias'])
        if w.shape != (source,target) or b.shape != (target,) or not np.isfinite(w).all() or not np.isfinite(b).all():
            raise ValueError('Invalid autoencoder weights')


def main():
    from monitor.ml.benchmark_data import load_native_data
    parser = argparse.ArgumentParser(description='Train an experimental CPU hybrid bundle from verified native data')
    parser.add_argument('--dataset', type=Path, required=True)
    parser.add_argument('--out', type=Path, required=True)
    parser.add_argument('--colpr', action='store_true', help='Include experimental CoLPR-inspired tabular contrastive model')
    args = parser.parse_args()
    result = train_bundle(load_native_data(args.dataset), args.out, colpr=args.colpr)
    print(json.dumps({k:result[k] for k in ('version','train_rows','autoencoder_train_rows','thresholds')}))


if __name__ == '__main__':
    main()
