from datetime import timedelta
from fastapi.testclient import TestClient
from conftest import event

def test_status_boundaries():
    from monitor.server.views import endpoint_status
    from monitor.contracts import utcnow
    now=utcnow()
    assert endpoint_status(None,now)=='never_seen'
    for age,want in [(30,'online'),(31,'stale'),(60,'stale'),(61,'offline')]:
        assert endpoint_status(now-timedelta(seconds=age),now)==want

def test_filtered_cursor_views_and_html_data(setup):
    app,headers,_=setup
    from monitor.contracts import Event,utcnow
    app.state.store.provision_endpoint('two')
    app.state.store.ingest('two',[Event(**event())],utcnow())
    with TestClient(app) as c:
        for route in ['events','windows','alerts']:
            assert c.get('/api/'+route,headers=headers).status_code==401
        for name in ['<img onerror=alert(1)>.txt','one.txt','two.txt']:
            c.post('/api/events',json={'endpoint_id':'test-one','events':[event(path=name)]},headers=headers)
        c.post('/auth/login',json={'password':'a-long-test-password'})
        first=c.get('/api/events?endpoint_id=test-one&limit=2').json()
        assert len(first['items'])==2 and first['next_cursor']
        second=c.get('/api/events',params={'endpoint_id':'test-one','limit':2,'cursor':first['next_cursor']}).json()
        assert len(second['items'])==1
        assert second['items'][0]['path']=='<img onerror=alert(1)>.txt'
        assert c.get('/api/events?limit=201').status_code==422
        assert c.get('/api/endpoints').json()['items'][0]['status']=='never_seen'
        assert c.get('/').status_code==200
        assert c.get('/static/app.js').status_code==200

def test_alert_api_preserves_nested_features(setup):
    from monitor.contracts import Event,utcnow
    from datetime import timedelta
    app,_,_=setup
    now=utcnow()
    app.state.store.ingest('test-one',[Event(**event(kind='moved',path=f'{i}.txt',dest_path=f'{i}.x',observed_at=now)) for i in range(30)],now)
    app.state.store.close_due_windows(now+timedelta(seconds=11))
    with TestClient(app) as c:
        c.post('/auth/login',json={'password':'a-long-test-password'})
        alert=c.get('/api/alerts').json()['items'][0]
        assert alert['score']==75 and alert['features']['unique_files']==30
