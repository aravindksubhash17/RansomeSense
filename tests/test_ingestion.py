from fastapi.testclient import TestClient
from conftest import event

def test_batch_auth_and_identity(setup):
    app, headers, _ = setup
    with TestClient(app) as c:
        batch = {"endpoint_id": "test-one", "events": [event()]}
        assert c.post('/api/events', json=batch).status_code == 401
        assert c.post('/api/events', json=batch, headers={"Authorization":"Bearer wrong"}).status_code == 401
        assert c.post('/api/events', json={**batch,"endpoint_id":"other"}, headers=headers).status_code == 401
        assert c.post('/api/events', json=batch, headers=headers).json()["accepted"] == 1

def test_retry_after_commit(setup):
    app, headers, _ = setup
    batch = {"endpoint_id":"test-one", "events":[event()]}
    with TestClient(app) as c:
        assert c.post('/api/events', json=batch, headers=headers).json()['accepted'] == 1
        assert c.post('/api/events', json=batch, headers=headers).json()['duplicates'] == 1
        batch['events'][0]['path'] = 'different.txt'
        assert c.post('/api/events', json=batch, headers=headers).status_code == 409
    assert app.state.store.count_events() == 1

def test_validation(setup):
    app, headers, _ = setup
    with TestClient(app) as c:
        for events in ([event() for _ in range(101)], [event(path='../private')],
                       [event(observed_at='2026-10-22T00:00:00')], [event(path='C:/private')],
                       [event(kind='unknown')], [event(entropy=9)], [event(path='x:stream')]):
            assert c.post('/api/events', json={"endpoint_id":"test-one","events":events}, headers=headers).status_code == 422
        assert c.post('/api/events', content=b'x' * 524289, headers=headers).status_code == 413

def test_restart_persists_history(setup):
    from monitor.server.app import create_app
    app, headers, settings = setup
    with TestClient(app) as c:
        c.post('/api/events', json={"endpoint_id":"test-one","events":[event()]}, headers=headers)
    with TestClient(create_app(settings)) as c:
        assert c.app.state.store.count_events() == 1
