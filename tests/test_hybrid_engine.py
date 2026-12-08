"""Exercise real training, safe artifact reload, fusion, and SHAP additivity."""
import importlib.util
import json
import math

import pytest


@pytest.fixture(scope='module')
def bundle(tmp_path_factory):
    for name in ('numpy','sklearn','xgboost','shap'):
        pytest.importorskip(name,reason='Install requirements-hybrid-lock.txt for hybrid tests')
    from monitor.ml.benchmark_data import Dataset, Example
    from monitor.dataset.schema import FEATURE_NAMES, PROFILE
    assert importlib.util.find_spec('monitor.ml.hybrid') is not None, 'Hybrid training is missing'
    from monitor.ml.hybrid import train_bundle
    rows = []
    for partition in ('train', 'validation', 'test'):
        for label in (0, 1):
            for i in range(20):
                n = 2 + i % 5 if label == 0 else 40 + i
                values = (n, 0, n, n, 0, 0, n, 1, n/10, 0, 0,
                          4.0 if label == 0 else 7.9, .01 if label == 0 else 3.1, n, 0 if label == 0 else n)
                rows.append(Example(f'{partition}-{label}-{i}', f'{partition}-{label}',
                                    f'{partition}-{label}', partition, label, values))
    data = Dataset(PROFILE, FEATURE_NAMES, tuple(rows), {'purpose': 'test only'})
    path = tmp_path_factory.mktemp('bundle') / 'model'
    train_bundle(data, path, trees=12, epochs=80)
    return path, data


def test_hybrid_scores_all_models_and_shap_reconstructs_outputs(bundle):
    from monitor.ml.hybrid import HybridEngine
    from monitor.dataset.schema import FEATURE_NAMES
    path, data = bundle
    engine = HybridEngine(path)
    result = engine.evaluate(dict(zip(FEATURE_NAMES, data.rows[-1].features)), rule_score=0)
    assert set(result['models']) == {'xgboost', 'random_forest', 'autoencoder'}
    assert result['status'] == 'ready' and result['alert']
    assert result['models']['autoencoder']['score'] >= 0
    for name in ('xgboost', 'random_forest'):
        model = result['models'][name]
        explanation = model['explanation']
        reconstructed = explanation['base_value'] + sum(v['contribution'] for v in explanation['features'])
        want = math.log(model['score'] / (1-model['score'])) if name == 'xgboost' else model['score']
        assert reconstructed == pytest.approx(want, abs=1e-4)
        assert explanation['method'] == 'TreeSHAP'
    assert engine.evaluate({'total': 0}, rule_score=0)['status'] == 'idle'


def test_fusion_never_vetoes_rules_and_anomaly_alone_is_advisory():
    assert importlib.util.find_spec('monitor.ml.hybrid') is not None, 'Hybrid engine is missing'
    from monitor.ml.hybrid import fuse
    assert fuse(75, False, False, False)['alert']
    assert not fuse(0, False, False, True)['alert']
    assert fuse(0, True, True, False)['alert']
    assert fuse(0, True, False, True)['alert']


def test_bundle_rejects_corruption_and_wrong_feature_contract(bundle, tmp_path):
    import shutil
    from monitor.ml.hybrid import HybridEngine
    path, _ = bundle
    copy = tmp_path / 'copy'
    shutil.copytree(path, copy)
    (copy / 'forest.json').write_text('{}')
    with pytest.raises(ValueError, match='hash'):
        HybridEngine(copy)
    shutil.copyfile(path / 'forest.json', copy / 'forest.json')
    metadata = json.loads((copy / 'manifest.json').read_text())
    metadata['feature_names'] = list(reversed(metadata['feature_names']))
    (copy / 'manifest.json').write_text(json.dumps(metadata))
    with pytest.raises(ValueError, match='contract'):
        HybridEngine(copy)


def test_server_persists_all_model_outputs_and_correlates_ml_evidence(bundle, tmp_path):
    from datetime import datetime, timedelta, timezone
    from fastapi.testclient import TestClient
    from monitor.server.config import ServerSettings
    from monitor.server.app import create_app
    from monitor.contracts import Event
    from conftest import event
    settings = ServerSettings.initialize(tmp_path/'server','hybrid-test-password')
    settings.hybrid_bundle = bundle[0]
    app = create_app(settings)
    store = app.state.store
    store.provision_endpoint('vm')
    now = datetime.now(timezone.utc).replace(second=0,microsecond=0)
    for offset in (0,20):
        at = now+timedelta(seconds=offset)
        store.ingest('vm',[Event(**event(kind='modified',path=f'docs/{i}.txt',observed_at=at,
                             entropy=7.9,entropy_delta=3.1)) for i in range(50)],at)
        store.close_due_windows(at+timedelta(seconds=11))
    with TestClient(app) as client:
        assert client.get('/api/evaluation').status_code == 401
        assert client.get('/api/incidents/1/alerts').status_code == 401
        client.post('/auth/login',json={'password':'hybrid-test-password'})
        incidents = client.get('/api/incidents').json()['items']
        assert len(incidents) == 1 and incidents[0]['alert_count'] == 2
        alerts = client.get(f"/api/incidents/{incidents[0]['seq']}/alerts?limit=1").json()
        assert len(alerts['items']) == 1 and alerts['next_cursor']
        models = alerts['items'][0]['hybrid']['models']
        assert set(models) == {'xgboost','random_forest','autoencoder'}
        assert models['xgboost']['explanation']['features']
        assert client.get('/api/endpoints').json()['detection']['mode'] == 'hybrid'


def test_model_failure_keeps_rule_alert_and_reports_degraded_status(bundle, tmp_path, monkeypatch):
    from datetime import datetime, timezone, timedelta
    from monitor.ml.hybrid import HybridEngine
    from monitor.server.db import Store
    from monitor.server.views import history
    from monitor.contracts import Event
    from conftest import event
    engine = HybridEngine(bundle[0])
    def broken(*args, **kwargs):
        raise RuntimeError('test inference failure')
    monkeypatch.setattr(engine.xgb, 'predict_proba', broken)
    store = Store(tmp_path/'store.db',hybrid=engine)
    store.provision_endpoint('vm')
    now = datetime.now(timezone.utc)
    store.ingest('vm',[Event(**event(kind='moved',path=f'{i}.txt',dest_path=f'{i}.demo',observed_at=now)) for i in range(30)],now)
    store.close_due_windows(now+timedelta(seconds=11))
    alert = history(store,'alerts',None,None,50)['items'][0]
    assert alert['score'] == 75
    assert alert['hybrid']['status'] == 'error' and store.hybrid_error == 'RuntimeError'


def test_threshold_boundary_does_not_round_back_to_float32(bundle):
    import numpy as np
    from monitor.ml.hybrid import calibration_threshold
    threshold = calibration_threshold([np.float32(.5)])
    assert not float(np.float32(.5)) >= threshold


def test_rule_only_and_excluded_windows_are_not_mislabeled_as_hybrid(setup):
    from datetime import timedelta
    from monitor.contracts import Event, utcnow
    from monitor.server.views import history
    from conftest import event
    app, _, _ = setup
    now = utcnow()
    store = app.state.store
    store.ingest('test-one',[Event(**event(source='replay',observed_at=now))],now)
    store.close_due_windows(now+timedelta(seconds=11))
    result = history(store,'windows',None,None,1)['items'][0]
    assert result['features']['total'] == 0
    assert not history(store,'alerts',None,None,1)['items']
