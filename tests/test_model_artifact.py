import hashlib
import json

import pytest

from monitor.dataset.schema import FEATURE_NAMES, PROFILE
from monitor.ml.benchmark_data import PE_FEATURES, PE_PROFILE
from monitor.ml.model_artifact import load_artifact, save_artifact


@pytest.mark.parametrize('algorithm', ['random_forest', 'xgboost'])
def test_saved_estimators_reproduce_nan_routing_masks_and_flags(tmp_path, ml_dependencies, algorithm):
    import numpy as np
    from sklearn.ensemble import RandomForestClassifier
    from xgboost import XGBClassifier
    x = np.zeros((24, 15), dtype=np.float32)
    x[:, 0] = np.tile([0, 1, 2, 3], 6)
    x[:, 11] = np.tile([np.nan, 1., 7., np.nan], 6)
    y = np.tile([0, 0, 1, 1], 6)
    mask = [0, 11]
    model = (RandomForestClassifier(n_estimators=8, max_depth=4, random_state=7, n_jobs=1)
             if algorithm == 'random_forest' else XGBClassifier(n_estimators=8, max_depth=2, n_jobs=1))
    model.fit(x[:, mask], y)
    expected = model.predict_proba(x[:, mask])[:, 1].astype(np.float32)
    save_artifact(model, tmp_path / 'model', algorithm=algorithm, profile=PROFILE,
                  feature_names=FEATURE_NAMES, selected_features=('total', 'entropy_mean'), threshold=.5)
    restored = load_artifact(tmp_path / 'model', expected_profile=PROFILE, feature_names=FEATURE_NAMES)
    np.testing.assert_array_equal(restored.predict_scores(x), expected)
    np.testing.assert_array_equal(restored.predict(x), expected >= .5)
    assert restored.metadata['live_enabled'] is False
    with pytest.raises(ValueError, match='profile'):
        load_artifact(tmp_path / 'model', expected_profile=PE_PROFILE, feature_names=PE_FEATURES)
    with pytest.raises(ValueError, match='order'):
        load_artifact(tmp_path / 'model', expected_profile=PROFILE, feature_names=FEATURE_NAMES[::-1])
    with pytest.raises(ValueError):
        restored.predict_scores(np.zeros((1, 14)))
    bad = x.copy()
    bad[0, 1] = np.nan  # Only entropy fields may be missing.
    with pytest.raises(ValueError):
        restored.predict_scores(bad)


def forest(tmp_path):
    from sklearn.ensemble import RandomForestClassifier
    model = RandomForestClassifier(n_estimators=1, bootstrap=False, random_state=1).fit([[0], [1], [2], [3]], [0, 0, 1, 1])
    directory = tmp_path / 'model'
    save_artifact(model, directory, algorithm='random_forest', profile=PE_PROFILE,
                  feature_names=PE_FEATURES, selected_features=('Machine',), threshold=.5)
    return directory


def test_corrupted_model_hash_is_rejected(tmp_path, ml_dependencies):
    directory = forest(tmp_path)
    with (directory / 'model.json').open('a') as stream:
        stream.write(' ')
    with pytest.raises(ValueError, match='hash'):
        load_artifact(directory, expected_profile=PE_PROFILE, feature_names=PE_FEATURES)


def test_cyclic_forest_is_rejected_even_with_updated_hash(tmp_path, ml_dependencies):
    directory = forest(tmp_path)
    path = directory / 'model.json'
    payload = json.loads(path.read_text())
    payload['trees'][0]['children_left'][0] = 0
    path.write_text(json.dumps(payload))
    metadata = json.loads((directory / 'metadata.json').read_text())
    metadata['model_sha256'] = hashlib.sha256(path.read_bytes()).hexdigest()
    (directory / 'metadata.json').write_text(json.dumps(metadata))
    with pytest.raises(ValueError, match='tree'):
        load_artifact(directory, expected_profile=PE_PROFILE, feature_names=PE_FEATURES)


def test_existing_artifact_cannot_be_overwritten(tmp_path, ml_dependencies):
    directory = forest(tmp_path)
    before = (directory / 'model.json').read_bytes()
    with pytest.raises(FileExistsError):
        forest(tmp_path)
    assert (directory / 'model.json').read_bytes() == before
