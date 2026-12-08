from datetime import datetime, timedelta, timezone

from fastapi.testclient import TestClient

from monitor.contracts import Event
from monitor.server.views import history
from conftest import event


def burst(store, endpoint, at, directory):
    store.ingest(endpoint, [Event(**event(kind='moved', path=f'{directory}/{i}.txt',
                 dest_path=f'{directory}/{i}.demo', observed_at=at)) for i in range(30)], at)
    store.close_due_windows(at + timedelta(seconds=11))


def test_incidents_correlate_paths_endpoint_and_time_without_losing_alerts(setup):
    app, _, _ = setup
    store = app.state.store
    store.provision_endpoint('two')
    at = datetime(2026, 12, 8, tzinfo=timezone.utc)
    burst(store, 'test-one', at, 'docs')
    burst(store, 'test-one', at+timedelta(seconds=20), 'docs')
    burst(store, 'test-one', at+timedelta(seconds=40), 'other')
    burst(store, 'two', at+timedelta(seconds=40), 'docs')
    burst(store, 'test-one', at+timedelta(seconds=400), 'docs')
    with TestClient(app) as client:
        assert client.get('/api/incidents').status_code == 401
        client.post('/auth/login', json={'password':'a-long-test-password'})
        response = client.get('/api/incidents?endpoint_id=test-one')
        assert response.status_code == 200, 'Incident API is missing'
        items = response.json()['items']
        assert len(items) == 3
        assert sorted(i['alert_count'] for i in items) == [1, 1, 2]
        alerts = client.get('/api/alerts?endpoint_id=test-one').json()['items']
        assert len(alerts) == 4 and all(a['incident_id'] for a in alerts)


def test_incident_update_is_atomic_with_alert_and_survives_restart(setup):
    from monitor.server.db import Store
    app, _, _ = setup
    store = app.state.store
    at = datetime(2026, 12, 8, tzinfo=timezone.utc)
    burst(store, 'test-one', at, 'docs')
    restarted = Store(store.path)
    burst(restarted, 'test-one', at+timedelta(seconds=20), 'docs')
    items = history(restarted, 'incidents', 'test-one', None, 50)['items']
    assert len(items) == 1 and items[0]['alert_count'] == 2
    assert restarted.close_due_windows(at+timedelta(seconds=50)) == 0
    assert history(restarted, 'incidents', None, None, 50)['items'][0]['alert_count'] == 2


def test_ml_alert_does_not_consume_cross_boundary_rule_evidence(tmp_path):
    from monitor.server.db import Store
    # Deterministic inference boundary: exercise real SQL evidence consumption,
    # independently of a trained model's predictions for these particular renames.
    class Detector:
        def evaluate(self, features, rule_score):
            return dict(status='ready',score=70,severity='high',alert=True,models={})
    store = Store(tmp_path/'cursor.db',hybrid=Detector())
    store.provision_endpoint('one')
    start = datetime(2026,12,8,tzinfo=timezone.utc)
    for offset in (9,11):
        at = start+timedelta(seconds=offset)
        store.ingest('one',[Event(**event(kind='moved',path=f'{offset}/{i}.txt',dest_path=f'{offset}/{i}.demo',observed_at=at)) for i in range(10)],at)
        store.close_due_windows(start+timedelta(seconds=10 if offset==9 else 20))
    windows = history(store,'windows',None,None,10)['items']
    assert windows[0]['features']['renamed'] == 20
    assert windows[0]['decision']['rule_score'] == 50
