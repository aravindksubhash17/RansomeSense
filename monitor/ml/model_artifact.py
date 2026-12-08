"""Non-executable offline artifacts with explicit feature contracts and masks."""
import json
import math
from pathlib import Path

from monitor.ml.benchmark_data import CONTRACTS
from monitor.ml.native import NULLABLE, sha256
from monitor.dataset.schema import PROFILE


def write_json(path, value):
    Path(path).write_text(json.dumps(value, indent=2, allow_nan=False) + '\n', encoding='utf-8')


def _contract(profile, names, selected, threshold):
    if profile not in CONTRACTS or tuple(names) != CONTRACTS[profile]:
        raise ValueError('Mismatched feature profile/order')
    if (not selected or len(set(selected)) != len(selected) or not set(selected) <= set(names)
            or type(threshold) not in (int, float) or not math.isfinite(threshold)
            or not 0 <= threshold <= 1 + 2**-23):
        raise ValueError('Invalid model feature mask or threshold')


def save_artifact(model, directory, *, algorithm, profile, feature_names, selected_features, threshold):
    import numpy as np

    _contract(profile, feature_names, selected_features, threshold)
    if algorithm not in ('random_forest', 'xgboost'):
        raise ValueError('Unsupported algorithm')
    if list(model.classes_) != [0, 1] or model.n_features_in_ != len(selected_features):
        raise ValueError('Estimator classes/features differ from the contract')
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=False)
    path = directory / 'model.json'
    if algorithm == 'xgboost':
        model.save_model(path)
    else:
        trees = []
        for estimator in model.estimators_:
            tree = estimator.tree_
            values = tree.value[:, 0, :]
            probabilities = values[:, 1] / values.sum(axis=1)
            thresholds = [float(v) if np.isfinite(v) else 'Infinity' if v > 0 else '-Infinity'
                          for v in tree.threshold]
            trees.append(dict(children_left=tree.children_left.tolist(), children_right=tree.children_right.tolist(),
                              feature=tree.feature.tolist(), threshold=thresholds,
                              missing_go_to_left=tree.missing_go_to_left.tolist(), probability=probabilities.tolist()))
        write_json(path, dict(format='random_forest_trees_v1', classes=[0, 1], trees=trees))
    metadata = dict(format_version=1, algorithm=algorithm, feature_profile=profile,
                    feature_names=list(feature_names), selected_features=list(selected_features),
                    positive_class=1, threshold=float(threshold), score_dtype='float32',
                    model_sha256=sha256(path), live_enabled=False, promotion_ready=False)
    write_json(directory / 'metadata.json', metadata)
    return metadata


def _load_forest(path, feature_count):
    import numpy as np

    payload = json.loads(path.read_text(encoding='utf-8'))
    if (payload.get('format') != 'random_forest_trees_v1' or payload.get('classes') != [0, 1]
            or not isinstance(payload.get('trees'), list) or not 1 <= len(payload['trees']) <= 1000):
        raise ValueError('Invalid forest format')
    result = []
    fields = {'children_left', 'children_right', 'feature', 'threshold', 'missing_go_to_left', 'probability'}
    total_nodes = 0
    for tree in payload['trees']:
        if not isinstance(tree, dict) or set(tree) != fields:
            raise ValueError('Invalid tree fields')
        size = len(tree['feature'])
        total_nodes += size
        if not 1 <= size <= 100000 or total_nodes > 5000000 or any(len(tree[k]) != size for k in fields):
            raise ValueError('Invalid tree dimensions')
        left, right, feature = (tree[k] for k in ('children_left', 'children_right', 'feature'))
        if any(type(v) is not int for values in (left, right, feature) for v in values):
            raise ValueError('Invalid tree indices')
        thresholds = [math.inf if v == 'Infinity' else -math.inf if v == '-Infinity' else v for v in tree['threshold']]
        if (any(type(v) not in (int, float) or math.isnan(v) for v in thresholds)
                or any(type(p) not in (int, float) or not math.isfinite(p) or not 0 <= p <= 1 for p in tree['probability'])
                or any(type(v) is not int or v not in (0, 1) for v in tree['missing_go_to_left'])):
            raise ValueError('Invalid tree values')
        seen, pending = set(), [0]
        while pending:
            node = pending.pop()
            if node in seen or not 0 <= node < size:
                raise ValueError('Invalid tree graph')
            seen.add(node)
            if left[node] == right[node] == -1:
                if feature[node] != -2:
                    raise ValueError('Invalid tree leaf')
            else:
                if not 0 <= feature[node] < feature_count:
                    raise ValueError('Invalid tree feature')
                pending.extend((left[node], right[node]))
        if len(seen) != size:
            raise ValueError('Unreachable tree nodes')
        result.append(dict(left=np.asarray(left), right=np.asarray(right), feature=np.asarray(feature),
                           threshold=np.asarray(thresholds), missing=np.asarray(tree['missing_go_to_left'], dtype=bool),
                           probability=np.asarray(tree['probability'])))
    return result


class OfflineArtifact:
    def __init__(self, metadata, model):
        self.metadata, self.model = metadata, model
        self.mask = [metadata['feature_names'].index(name) for name in metadata['selected_features']]

    def predict_scores(self, matrix):
        import numpy as np

        matrix = np.asarray(matrix, dtype=np.float32)
        if matrix.ndim != 2 or matrix.shape[1] != len(self.metadata['feature_names']):
            raise ValueError('Input does not match feature order/length')
        allowed = [self.metadata['feature_profile'] == PROFILE and name in NULLABLE
                   for name in self.metadata['feature_names']]
        if (np.isinf(matrix).any() or (matrix < 0).any()
                or np.isnan(matrix[:, [i for i, ok in enumerate(allowed) if not ok]]).any()):
            raise ValueError('Invalid or missing feature values')
        matrix = matrix[:, self.mask]
        if not len(matrix):
            return np.empty(0, dtype=np.float32)
        if self.metadata['algorithm'] == 'xgboost':
            return self.model.predict_proba(matrix)[:, 1].astype(np.float32)
        total = np.zeros(len(matrix), dtype=float)
        for tree in self.model:
            nodes = np.zeros(len(matrix), dtype=int)
            active = tree['left'][nodes] != -1
            while active.any():
                indices = np.flatnonzero(active)
                at = nodes[indices]
                values = matrix[indices, tree['feature'][at]]
                go_left = np.where(np.isnan(values), tree['missing'][at], values <= tree['threshold'][at])
                nodes[indices] = np.where(go_left, tree['left'][at], tree['right'][at])
                active = tree['left'][nodes] != -1
            total += tree['probability'][nodes]
        return (total / len(self.model)).astype(np.float32)

    def predict(self, matrix):
        return self.predict_scores(matrix) >= self.metadata['threshold']


def load_artifact(directory, *, expected_profile, feature_names):
    directory = Path(directory)
    metadata = json.loads((directory / 'metadata.json').read_text(encoding='utf-8'))
    if metadata.get('feature_profile') != expected_profile:
        raise ValueError('Artifact profile does not match requested inputs')
    if metadata.get('feature_names') != list(feature_names):
        raise ValueError('Artifact feature order does not match requested inputs')
    _contract(expected_profile, feature_names, metadata['selected_features'], metadata['threshold'])
    if (metadata.get('format_version') != 1 or metadata.get('positive_class') != 1
            or metadata.get('score_dtype') != 'float32' or metadata.get('live_enabled') is not False
            or metadata.get('promotion_ready') is not False):
        raise ValueError('Unsupported offline model contract')
    if sha256(directory / 'model.json') != metadata.get('model_sha256'):
        raise ValueError('Model hash mismatch')
    if metadata['algorithm'] == 'random_forest':
        model = _load_forest(directory / 'model.json', len(metadata['selected_features']))
    elif metadata['algorithm'] == 'xgboost':
        from xgboost import XGBClassifier
        model = XGBClassifier()
        model.load_model(directory / 'model.json')
        if model.n_features_in_ != len(metadata['selected_features']) or list(model.classes_) != [0, 1]:
            raise ValueError('Saved estimator differs from feature contract')
    else:
        raise ValueError('Unsupported algorithm')
    return OfflineArtifact(metadata, model)
