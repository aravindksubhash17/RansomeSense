import importlib.util
import pytest


def test_evaluation_includes_misses_and_false_alarms_with_signed_damage_lead():
    assert importlib.util.find_spec('monitor.ml.evaluate_hybrid') is not None, 'Evaluation is missing'
    from monitor.ml.evaluate_hybrid import summarize_episodes
    result = summarize_episodes([
        dict(label=1, started_at=0, detected_at=3, damage_at=5, files_changed_at_detection=10),
        dict(label=1, started_at=0, detected_at=None, damage_at=5, files_changed_at_detection=None),
        dict(label=1, started_at=0, detected_at=7, damage_at=5, files_changed_at_detection=30),
        dict(label=0, started_at=0, detected_at=1, damage_at=None, files_changed_at_detection=0),
        dict(label=0, started_at=0, detected_at=None, damage_at=None, files_changed_at_detection=None),
    ])
    assert result['recall'] == pytest.approx(2/3)
    assert result['false_positive_rate'] == .5
    assert result['missed_attacks'] == 1
    assert result['detection_latency_seconds']['mean'] == 5
    assert result['early_detection_rate'] == pytest.approx(1/3)
    assert result['episodes'][0]['lead_before_damage_seconds'] == 2
    assert result['episodes'][2]['lead_before_damage_seconds'] == -2
    assert result['episodes'][1]['latency_seconds'] is None


def test_broken_optional_report_does_not_stop_monitoring(tmp_path):
    from fastapi.testclient import TestClient
    from monitor.server.app import create_app
    from monitor.server.config import ServerSettings
    settings = ServerSettings.initialize(tmp_path/'server','long-test-password')
    settings.evaluation_report = tmp_path/'interrupted.json'
    settings.evaluation_report.write_text('{')
    app = create_app(settings)
    with TestClient(app) as client:
        client.post('/auth/login',json={'password':'long-test-password'})
        assert client.get('/api/endpoints').status_code == 200
        report = client.get('/api/evaluation').json()
        assert report['report'] is None and report['report_error']
