from dataclasses import replace
import json

import pytest

from monitor.dataset.schema import FEATURE_NAMES, PROFILE
from monitor.ml.benchmark_data import Dataset, Example, PE_FEATURES, PE_PROFILE, pattern_key
from monitor.ml.benchmark import Candidate, compare, balanced_weights, budget_threshold
from monitor.ml.model_artifact import load_artifact


def native_data():
    rows = []
    for part in ('train', 'validation', 'test'):
        for capture in range(6):
            for window in range(5):
                attack = int(capture % 2 == 1 and window > 0)
                values = [0.] * 15
                values[0] = values[2] = values[3] = float(1 + 20 * attack + window)
                values[7] = float(capture % 3 + 1)
                values[11] = None if window == 0 else 1. + 6 * attack
                values[12] = None if window == 0 else 5. * attack
                rows.append(Example(f'{part}-{capture}-{window}', f'{part}-{capture}',
                                    f'{part}-family-{capture % 2}', part, attack, tuple(values)))
    return Dataset(PROFILE, FEATURE_NAMES, tuple(rows), {'fixture': True})


def pe_data():
    rows = []
    for part_index, part in enumerate(('train', 'validation', 'test')):
        for i in range(30):
            values = (332., float(i + part_index * 100), float(i % 2 * 50), *([0.] * 12))
            key = pattern_key(values)
            rows.append(Example(f'{part}-{i}', key, key, part, i % 2, values))
    return Dataset(PE_PROFILE, PE_FEATURES, tuple(rows), {'fixture': True})


CANDIDATES = (Candidate('random_forest', {'max_depth': 3, 'min_samples_leaf': 1, 'max_features': 1.}),
              Candidate('xgboost', {'max_depth': 2, 'min_child_weight': 1, 'reg_lambda': 1.}))


def test_threshold_budget_handles_ties_and_float32_rounding(ml_dependencies):
    import numpy as np
    scores = np.array([.8, .8, .9, 1.], dtype=np.float32)
    threshold = budget_threshold([0, 1, 1, 1], scores, 0.)
    assert scores[0] < threshold and sum(scores >= threshold) == 2
    all_tied = np.array([1., 1.], dtype=np.float32)
    threshold = budget_threshold([0, 1], all_tied, 0.)
    assert not (all_tied >= threshold).any()
    assert threshold == 1.0000001192092896
    assert budget_threshold([0, 0, 1, 1], [.1, .4, .4, .9], .5) == float(np.float32(.4))


def test_weighting_uses_fit_rows_only_and_balances_classes(ml_dependencies):
    import numpy as np
    data = native_data()
    indices = [0, 1, 2, 6, 11]
    weights = balanced_weights(data.rows, indices)
    # Three benign rows in group A, one positive in B, one benign in C.
    # Before class balancing, negative mass is twice the positive mass.
    np.testing.assert_allclose(weights[:3], [5/9] * 3)
    assert weights[3] == 10/3
    assert weights[4] == 5/3


@pytest.mark.parametrize('factory', [native_data, pe_data])
def test_actual_training_is_independent_of_test_labels_and_reloadable(tmp_path, ml_dependencies, factory):
    import numpy as np
    data = factory()
    kwargs = dict(candidates=CANDIDATES, n_estimators=8, early_stopping_rounds=3, seed=7)
    report = compare(data, tmp_path / 'a', **kwargs)
    altered = replace(data, rows=tuple(replace(r, label=1-r.label) if r.partition == 'test' else r for r in data.rows))
    other = compare(altered, tmp_path / 'b', **kwargs)
    assert report['selected_algorithm'] == other['selected_algorithm']
    assert report['selection_basis'] == other['selection_basis']
    for algorithm in ('random_forest', 'xgboost'):
        before, after = report['finalists'][algorithm], other['finalists'][algorithm]
        assert before['threshold'] == after['threshold']
        assert before['model_sha256'] == after['model_sha256']
        restored = load_artifact(tmp_path / 'a' / algorithm, expected_profile=data.profile, feature_names=data.feature_names)
        test_x = np.asarray([r.features for r in data.rows if r.partition == 'test'], dtype=float)
        predictions = restored.predict_scores(test_x)
        saved = json.loads((tmp_path / 'a' / f'{algorithm}-test-predictions.json').read_text())
        np.testing.assert_array_equal(predictions, [r['score'] for r in saved])
        assert before['reload_max_error'] == 0.
    assert report['live_enabled'] is False and report['promotion_ready'] is False
    if data.profile == PE_PROFILE:
        assert all(len(c['folds']) == 3 for c in report['candidates'])
        folds = json.loads((tmp_path / 'a' / 'cv-splits.json').read_text())
        for fold in folds:
            assert not set(fold['fit_groups']) & set(fold['score_groups'])
            assert set(fold['fit_rows'] + fold['score_rows']) == {r.row_id for r in data.rows if r.partition == 'train'}
    with pytest.raises(FileExistsError):
        compare(data, tmp_path / 'a', **kwargs)


def test_failure_does_not_publish_a_partial_experiment(tmp_path, ml_dependencies):
    invalid = replace(native_data(), rows=tuple(r for r in native_data().rows if r.partition != 'test'))
    output = tmp_path / 'experiment'
    with pytest.raises(ValueError):
        compare(invalid, output, candidates=CANDIDATES, n_estimators=8, early_stopping_rounds=3)
    assert not output.exists()


@pytest.mark.parametrize('partition,cohort', [('train', 'word_processor'), ('validation', 'spreadsheet')])
def test_office_cannot_be_claimed_as_holdout_after_family_selection(tmp_path, ml_dependencies, partition, cohort):
    data = native_data()
    data = replace(data, rows=tuple(replace(r, cohort=cohort) if r.partition == partition else r for r in data.rows))
    with pytest.raises(ValueError, match='Office family'):
        compare(data, tmp_path / 'out', candidates=CANDIDATES, n_estimators=8, early_stopping_rounds=3,
                office_directory=tmp_path / 'office')
    assert not (tmp_path / 'out').exists()


@pytest.mark.parametrize('source', ['dataset', 'office'])
def test_output_cannot_be_written_inside_immutable_inputs(tmp_path, ml_dependencies, source):
    root = tmp_path / source
    root.mkdir()
    (root / 'evidence.txt').write_text('original')
    data = native_data()
    kwargs = {}
    if source == 'dataset':
        data = replace(data, provenance={'dataset': str(root)})
    else:
        kwargs['office_directory'] = root
    with pytest.raises(ValueError, match='inside'):
        compare(data, root / 'run', candidates=CANDIDATES, n_estimators=8, early_stopping_rounds=3, **kwargs)
    assert sorted(p.name for p in root.iterdir()) == ['evidence.txt']


def test_late_serialization_failure_removes_staging_without_publication(tmp_path, ml_dependencies, monkeypatch):
    import monitor.ml.benchmark as benchmark
    original = benchmark.save_artifact
    def fail_after_serializing(*args, **kwargs):
        original(*args, **kwargs)
        raise RuntimeError('Injected failure after a real model was serialized')
    monkeypatch.setattr(benchmark, 'save_artifact', fail_after_serializing)
    with pytest.raises(RuntimeError, match='Injected'):
        compare(native_data(), tmp_path / 'out', candidates=CANDIDATES, n_estimators=8, early_stopping_rounds=3)
    assert list(tmp_path.iterdir()) == []
