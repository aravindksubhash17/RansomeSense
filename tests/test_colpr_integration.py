import json
import shutil

import pytest

from test_colpr import data


@pytest.fixture(scope='module')
def extended_bundle(data, tmp_path_factory):
    for name in ('shap','xgboost'):
        pytest.importorskip(name)
    from monitor.ml.hybrid import train_bundle
    destination = tmp_path_factory.mktemp('contrastive')/'bundle'
    train_bundle(data, destination, trees=12, epochs=80, colpr=True)
    return destination


def test_contrastive_vote_requires_tree_corroboration_and_preserves_rules():
    from monitor.ml.hybrid import fuse
    assert not fuse(0, False, False, False, colpr=True)['alert']
    assert not fuse(0, False, False, True, colpr=True)['alert']
    result = fuse(0, True, False, False, colpr=True)
    assert result['alert'] and result['score'] == 50
    assert 'contrastive_and_supervised' in result['reasons']
    assert fuse(75, False, False, False, colpr=False)['score'] == 75


def test_v2_runs_four_models_and_rejects_corruption(extended_bundle, data, tmp_path):
    from monitor.ml.hybrid import HybridEngine, digest
    engine = HybridEngine(extended_bundle)
    names = {'xgboost','random_forest','autoencoder','colpr_inspired'}
    assert set(engine.model_names) == names
    result = engine.evaluate(dict(zip(data.feature_names, data.rows[-1].features)), rule_score=75)
    assert set(result['models']) == names and result['alert']
    assert result['models']['colpr_inspired']['method'] == 'colpr_inspired_tabular_v1'
    assert 'explanation' not in result['models']['colpr_inspired']
    assert result['models']['xgboost']['explanation']['method'] == 'TreeSHAP'
    destination = tmp_path/'damaged'
    shutil.copytree(extended_bundle, destination)
    (destination/'colpr.json').write_text('{}')
    with pytest.raises(ValueError, match='hash'):
        HybridEngine(destination)
    # A matching hash does not exempt malformed parameters from validation.
    manifest = json.loads((destination/'manifest.json').read_text())
    manifest['files']['colpr.json'] = digest(destination/'colpr.json')
    (destination/'manifest.json').write_text(json.dumps(manifest))
    with pytest.raises(ValueError, match='Contrastive'):
        HybridEngine(destination)


def test_api_exposes_contrastive_evidence_on_persisted_incident(extended_bundle, tmp_path):
    from datetime import datetime, timedelta, timezone
    from fastapi.testclient import TestClient
    from monitor.server.config import ServerSettings
    from monitor.server.app import create_app
    from monitor.contracts import Event
    from conftest import event
    settings = ServerSettings.initialize(tmp_path/'server','contrastive-test-password')
    settings.hybrid_bundle = extended_bundle
    app = create_app(settings)
    store = app.state.store
    store.provision_endpoint('vm')
    now = datetime.now(timezone.utc)
    store.ingest('vm',[Event(**event(kind='moved',path=f'docs/{i}.txt',dest_path=f'docs/{i}.demo',observed_at=now)) for i in range(30)],now)
    store.close_due_windows(now+timedelta(seconds=11))
    with TestClient(app) as client:
        assert client.get('/api/incidents').status_code == 401
        client.post('/auth/login',json={'password':'contrastive-test-password'})
        assert 'colpr_inspired' in client.get('/api/endpoints').json()['detection']['models']
        incident = client.get('/api/incidents').json()['items'][0]
        model = incident['latest_evidence']['hybrid']['models']['colpr_inspired']
        assert isinstance(model['score'],float) and isinstance(model['flagged'],bool)


def test_evaluation_reports_standalone_and_ablation_metrics(extended_bundle, data):
    from monitor.ml.hybrid import HybridEngine
    from monitor.ml.evaluate_hybrid import evaluate_dataset
    report = evaluate_dataset(HybridEngine(extended_bundle), data)
    assert 'colpr_inspired' in report['component_metrics']
    assert report['component_metrics']['colpr_inspired']['rows'] == 32
    assert 0 <= report['component_metrics']['colpr_inspired']['accuracy'] <= 1
    assert report['without_colpr']['rows'] == report['window']['rows']
    assert report['contrastive_inference']['wall_ms']['count'] == 32
    assert report['contrastive_inference']['wall_ms']['p95'] >= 0
    assert report['contrastive_inference']['mean_cpu_ms'] >= 0


@pytest.mark.parametrize('bundle_name', ['hybrid-v1','hybrid-colpr-v1'])
def test_cli_loads_report_matching_selected_shipped_bundle(bundle_name, tmp_path, monkeypatch):
    import sys
    from pathlib import Path
    from fastapi.testclient import TestClient
    from monitor.server.config import ServerSettings
    from monitor.server import cli
    for name in ('shap','xgboost'):
        pytest.importorskip(name)
    root = Path(__file__).resolve().parents[1]
    ServerSettings.initialize(tmp_path/'server','report-test-password')
    config = tmp_path/'server.toml'
    config.write_text('directory = "server"\n[hybrid]\nbundle = '+json.dumps((root/'models'/bundle_name).as_posix()))
    captured = {}
    # Stub only the external listener; configuration, model loading, report
    # loading and authenticated API serialization remain real.
    monkeypatch.setattr(cli.uvicorn,'run',lambda app,**kwargs:captured.update(app=app))
    monkeypatch.setattr(sys,'argv',['sentinel','serve','--config',str(config)])
    cli.main()
    with TestClient(captured['app']) as client:
        client.post('/auth/login',json={'password':'report-test-password'})
        assert client.get('/api/evaluation').json()['matches_active_model'] is True
