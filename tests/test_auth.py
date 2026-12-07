from fastapi.testclient import TestClient
from itsdangerous import TimestampSigner

def test_operator_auth_origin_and_logout(setup):
    app, headers, _ = setup
    with TestClient(app) as c:
        assert c.get('/api/endpoints', headers=headers).status_code == 401
        assert c.post('/auth/login', json={'password':'a-long-test-password'}, headers={'Origin':'https://evil.example'}).status_code == 403
        r = c.post('/auth/login', json={'password':'a-long-test-password'})
        assert r.status_code == 200
        assert 'HttpOnly' in r.headers['set-cookie'] and 'samesite=strict' in r.headers['set-cookie'].lower()
        assert c.get('/api/endpoints').status_code == 200
        assert c.post('/auth/logout').status_code == 200
        assert c.get('/api/endpoints').status_code == 401

def test_login_throttling(setup):
    app, _, _ = setup
    with TestClient(app) as c:
        for _ in range(5):
            assert c.post('/auth/login', json={'password':'wrong'}).status_code == 401
        assert c.post('/auth/login', json={'password':'a-long-test-password'}).status_code == 429

def test_tampered_expired_and_restart_sessions(setup, monkeypatch):
    from monitor.server.app import create_app
    app, _, settings = setup
    with TestClient(app) as c:
        c.cookies.set('session','tampered')
        assert c.get('/api/endpoints').status_code == 401
        c.cookies.clear()
        c.post('/auth/login', json={'password':'a-long-test-password'})
        cookie = c.cookies.get('session')
    with TestClient(create_app(settings)) as c:
        c.cookies.set('session',cookie)
        assert c.get('/api/endpoints').status_code == 200
        original = TimestampSigner.get_timestamp
        monkeypatch.setattr(TimestampSigner, 'get_timestamp', lambda self: original(self) + 28801)
        assert c.get('/api/endpoints').status_code == 401
