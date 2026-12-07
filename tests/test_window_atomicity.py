"""A SQLite abort during alert insertion must roll back window closure too."""
from datetime import timedelta
import sqlite3
import pytest
from conftest import event

def test_alert_insertion_failure_rolls_back_window_closure(setup):
    from monitor.contracts import Event,utcnow
    app,_,_=setup
    store=app.state.store;now=utcnow()
    store.ingest('test-one',[Event(**event(kind='moved',path=f'{i}.txt',dest_path=f'{i}.x',observed_at=now)) for i in range(30)],now)
    with store.connection() as db:
        db.execute("CREATE TRIGGER fail_alert BEFORE INSERT ON alerts BEGIN SELECT RAISE(ABORT,'injected failure'); END")
    with pytest.raises(sqlite3.IntegrityError):
        store.close_due_windows(now+timedelta(seconds=11))
    with store.connection() as db:
        assert db.execute('SELECT closed FROM windows').fetchone()[0]==0
        assert db.execute('SELECT COUNT(*) FROM alerts').fetchone()[0]==0
        db.execute('DROP TRIGGER fail_alert')
    store.close_due_windows(now+timedelta(seconds=11))
    with store.connection() as db:
        assert db.execute('SELECT closed FROM windows').fetchone()[0]==1
        assert db.execute('SELECT COUNT(*) FROM alerts').fetchone()[0]==1
