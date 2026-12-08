from copy import deepcopy
import hashlib
import json
from pathlib import Path

import pytest

from monitor.ml.assess import assess_report, verify_experiment


def report():
    metrics = {'false_positive_rate': 0., 'recall': .9}
    result = {'validation': dict(metrics), 'test': dict(metrics),
              'office': {'results': {'word': {'flagged_windows': 0, 'windows': 10, 'nonempty_windows': 2},
                                    'excel': {'flagged_windows': 0, 'windows': 10, 'nonempty_windows': 2}}}}
    return {'feature_profile': 'sentinel_collector_v1', 'empirical_false_positive_budget': 0.,
            'selected_algorithm': 'random_forest', 'finalists': {'random_forest': result, 'xgboost': deepcopy(result)}}


def test_failed_holdout_rejects_selection_without_reselecting_from_test():
    data = report()
    data['finalists']['random_forest']['test']['false_positive_rate'] = .25
    data['finalists']['random_forest']['office']['results']['word']['flagged_windows'] = 41
    result = assess_report(data)
    assert result['selected_algorithm'] == 'random_forest'
    assert result['selected_candidate_passes_observed_checks'] is False
    assert result['finalists']['random_forest']['passed'] is False
    assert result['finalists']['xgboost']['passed'] is True
    assert result['promotion_ready'] is False
    assert len(result['finalists']['random_forest']['failures']) == 2


def test_missing_office_evidence_cannot_pass_native_check():
    data = report()
    del data['finalists']['random_forest']['office']
    assert not assess_report(data)['finalists']['random_forest']['passed']


def test_no_detection_cannot_pass_just_because_there_are_no_false_positives():
    data = report()
    data['finalists']['random_forest']['test']['recall'] = 0.
    assert not assess_report(data)['finalists']['random_forest']['passed']


@pytest.mark.parametrize('windows,nonempty', [(0, 0), (10, 0), (10, 11)])
def test_empty_or_invalid_office_capture_cannot_pass(windows, nonempty):
    data = report()
    data['finalists']['random_forest']['office']['results']['word'].update(windows=windows, nonempty_windows=nonempty)
    assert not assess_report(data)['finalists']['random_forest']['passed']


def test_assessment_destination_cannot_corrupt_verified_experiment(tmp_path, monkeypatch):
    from monitor.ml.assess import main
    payload = json.dumps(report()).encode()
    (tmp_path / 'report.json').write_bytes(payload)
    manifest = json.dumps({'files': {'report.json': hashlib.sha256(payload).hexdigest()}})
    (tmp_path / 'manifest.json').write_text(manifest)
    monkeypatch.setattr('sys.argv', ['assess', str(tmp_path), '--output', str(tmp_path / 'assessment.json')])
    with pytest.raises(ValueError, match='inside'):
        main()
    assert verify_experiment(tmp_path) == report()


def test_experiment_verification_checks_inventory_and_hashes(tmp_path):
    (tmp_path / 'report.json').write_text(json.dumps(report()))
    (tmp_path / 'manifest.json').write_text(json.dumps({'files': {'report.json': '0' * 64}}))
    with pytest.raises(ValueError, match='hash'):
        verify_experiment(tmp_path)


def test_trained_native_xgboost_retains_office_and_attack_benchmark(ml_dependencies):
    from monitor.dataset.schema import FEATURE_NAMES, PROFILE
    from monitor.ml.benchmark_data import load_native_data
    from monitor.ml.model_artifact import load_artifact
    from monitor.ml.office_check import load_office_smoke

    root = Path(__file__).resolve().parents[1]
    experiment = root / 'models/sentinel-model-comparison-v1'
    if not experiment.exists():
        pytest.skip('Published local training experiment is not included in this checkout')
    verified = verify_experiment(experiment)
    # This is a historical regression check, never new selection evidence.
    model = load_artifact(experiment / 'xgboost', expected_profile=PROFILE, feature_names=FEATURE_NAMES)
    data = load_native_data(root / 'datasets/sentinel-apps-v3')
    rows = [r for r in data.rows if r.partition == 'test']
    flags = model.predict([r.features for r in rows])
    assert sum(bool(flag) for row, flag in zip(rows, flags) if row.label == 0) == 0
    assert sum(bool(flag) for row, flag in zip(rows, flags) if row.label == 1) == 14
    assert len({row.group for row, flag in zip(rows, flags) if row.label and flag}) == 3
    for capture in load_office_smoke(root / 'datasets/office-smoke-v1'):
        assert not model.predict([[row[name] for name in FEATURE_NAMES] for row in capture['windows']]).any()
    assessment = assess_report(verified)
    assert not assessment['finalists']['random_forest']['passed']
    assert assessment['finalists']['xgboost']['passed']
