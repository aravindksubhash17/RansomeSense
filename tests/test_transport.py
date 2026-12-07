import httpx
import pytest
from fastapi.testclient import TestClient
from conftest import event

def test_timeout_retry_after_commit_and_heartbeat(setup,tmp_path):
    from monitor.agent.spool import Spool
    from monitor.agent.transport import Sender
    from monitor.contracts import Event
    app,headers,_=setup
    spool=Spool(tmp_path/'spool.db')
    row=Event(**event()); spool.enqueue(row)
    with TestClient(app) as client:
        # A real server commit followed by a lost acknowledgement.
        client.post('/api/events',json={'endpoint_id':'test-one','events':[row.model_dump(mode='json')]},headers=headers)
        def fail(request):
            raise httpx.ReadTimeout('lost acknowledgement')
        with httpx.Client(transport=httpx.MockTransport(fail)) as offline:
            sender=Sender(spool,'http://testserver','test-one',headers['Authorization'][7:],client=offline)
            assert sender.flush() is False
            assert spool.stats()['queue_depth']==1
        sender=Sender(spool,'http://testserver','test-one',headers['Authorization'][7:],client=client)
        assert sender.flush() is True
        assert spool.stats()['queue_depth']==0 and app.state.store.count_events()==1
        assert sender.heartbeat() is True
        assert app.state.store.endpoints()[0]['health']['queue_depth']==0

@pytest.mark.parametrize('status',[401,413,422])
def test_permanent_error_preserves_queue_and_slows_retry(tmp_path,status):
    from monitor.agent.spool import Spool
    from monitor.agent.transport import Sender
    from monitor.contracts import Event
    spool=Spool(tmp_path/'spool.db'); spool.enqueue(Event(**event()))
    with httpx.Client(transport=httpx.MockTransport(lambda r:httpx.Response(status))) as client:
        sender=Sender(spool,'http://localhost','id','secret',client=client)
        assert not sender.flush()
        assert sender.retry_delay==30 and spool.stats()['queue_depth']==1
        assert 'rejected' in sender.delivery_status

def test_old_reconnected_batch_history_only(setup,tmp_path):
    from datetime import timedelta
    from monitor.contracts import Event,utcnow
    from monitor.agent.spool import Spool
    from monitor.agent.transport import Sender
    app,headers,_=setup
    s=Spool(tmp_path/'spool.db'); s.enqueue(Event(**event(observed_at=utcnow()-timedelta(minutes=2))))
    with TestClient(app) as client:
        sender=Sender(s,'http://testserver','test-one',headers['Authorization'][7:],client=client)
        assert sender.flush()
    with app.state.store.connection() as db:
        assert db.execute('SELECT eligibility FROM events').fetchone()[0]=='delayed'
