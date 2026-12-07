from datetime import datetime,timezone,timedelta
from conftest import event

def test_quiet_window_closes_and_restart_during_close(setup):
    from monitor.contracts import Event
    from monitor.server.db import Store
    app, _, settings = setup
    store = app.state.store
    now = datetime(2026,10,22,10,0,1,tzinfo=timezone.utc)
    rows = [Event(**event(kind='moved',path=f'{i}.txt',dest_path=f'{i}.changed',observed_at=now)) for i in range(30)]
    store.ingest('test-one',rows,now)
    assert store.close_due_windows(now) == 0
    restarted = Store(settings.directory/'monitor.db')
    assert restarted.close_due_windows(now+timedelta(seconds=10)) == 1
    assert restarted.close_due_windows(now+timedelta(seconds=20)) == 0
    with restarted.connection() as db:
        assert db.execute('SELECT COUNT(*) FROM alerts').fetchone()[0] == 1

def test_delayed_and_replay_excluded_and_endpoints_separate(setup):
    from monitor.contracts import Event
    app, _, _ = setup
    s = app.state.store
    s.provision_endpoint('two')
    now = datetime(2026,10,22,10,0,1,tzinfo=timezone.utc)
    for offset, source in [(-31,'live'),(31,'live'),(0,'replay')]:
        rows = [Event(**event(kind='moved',path=f'{i}.txt',dest_path=f'{i}.x',observed_at=now+timedelta(seconds=offset),source=source)) for i in range(30)]
        s.ingest('test-one',rows,now)
    for name in ['test-one','two']:
        s.ingest(name,[Event(**event(observed_at=now+timedelta(seconds=n))) for n in [-30,30]],now)
    s.close_due_windows(now+timedelta(seconds=10))
    import json
    with s.connection() as db:
        windows = db.execute('SELECT * FROM windows ORDER BY endpoint_id').fetchall()
        assert len(windows) == 2
        assert json.loads(windows[0]['features'])['total'] == 2
        assert json.loads(windows[0]['features'])['excluded'] == 90
        assert json.loads(windows[1]['features'])['total'] == 2
        assert db.execute('SELECT COUNT(*) FROM alerts').fetchone()[0] == 0

def test_retention_preserves_pending_windows(setup):
    from monitor.contracts import Event
    app, _, _ = setup
    s = app.state.store
    old = datetime(2026,10,1,tzinfo=timezone.utc)
    s.ingest('test-one',[Event(**event(observed_at=old))],old)
    s.prune(old+timedelta(days=10),7)
    assert s.count_events() == 1
    s.close_due_windows(old+timedelta(days=10))
    s.prune(old+timedelta(days=10),7)
    assert s.count_events() == 0
