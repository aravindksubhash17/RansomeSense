from conftest import event

def test_capacity_and_restart(tmp_path):
    from monitor.agent.spool import Spool
    from monitor.contracts import Event
    s=Spool(tmp_path/'spool.db')
    # Prepopulate persisted pending rows to exercise the real boundary without 10k fsyncs.
    with s.connection() as db:
        db.executemany('INSERT INTO pending(event_id,payload) VALUES (?,?)',
                       [(str(i),Event(**event()).model_dump_json()) for i in range(10000)])
    assert not s.enqueue(Event(**event()))
    assert Spool(tmp_path/'spool.db').stats()['dropped_events'] == 1
    assert s.stats()['queue_depth'] == 10000
    assert len(s.peek()) == 100

def test_acknowledgement_preserves_other_events(tmp_path):
    from monitor.agent.spool import Spool
    from monitor.contracts import Event
    s=Spool(tmp_path/'spool.db')
    a,b=Event(**event()),Event(**event())
    assert s.enqueue(a) and s.enqueue(b)
    s.ack([str(a.event_id)])
    assert Spool(tmp_path/'spool.db').peek()[0].event_id == b.event_id
    s.increment('collection_errors')
    assert Spool(tmp_path/'spool.db').stats()['collection_errors']==1
