import time
from watchdog.events import FileModifiedEvent, FileMovedEvent, FileDeletedEvent, DirModifiedEvent

def test_conversion_baselines_and_directory_exclusion(tmp_path):
    from monitor.agent.collector import Collector
    rows = []
    c = Collector(tmp_path,lambda e: rows.append(e) is None)
    path = tmp_path/'example.txt'; path.write_bytes(b'a'*100)
    c.process(FileModifiedEvent(str(path)))
    assert rows[-1].entropy_delta is None
    path.write_bytes(bytes(range(256)))
    c.process(FileModifiedEvent(str(path)))
    assert rows[-1].entropy_delta == 8
    c.process(DirModifiedEvent(str(tmp_path)))
    assert len(rows) == 2
    c.process(FileDeletedEvent(str(path)))
    c.process(FileModifiedEvent(str(path)))
    assert rows[-1].entropy_delta is None
    c.process(FileMovedEvent(str(path),str(tmp_path.parent/'outside.txt')))
    assert rows[-1].dest_path is None and rows[-1].boundary_move

def test_live_watcher_all_types(tmp_path):
    from monitor.agent.collector import Collector
    rows = []
    c = Collector(tmp_path,lambda e: rows.append(e) is None)
    c.start()
    try:
        time.sleep(.2)
        p=tmp_path/'file.txt'; p.write_text('test')
        time.sleep(.2); p.write_text('changed')
        time.sleep(.2); q=tmp_path/'file.changed'; p.rename(q)
        time.sleep(.2); q.unlink()
        deadline=time.monotonic()+5
        while time.monotonic()<deadline and not {'created','modified','moved','deleted'} <= {e.kind for e in rows}:
            time.sleep(.05)
        assert {'created','modified','moved','deleted'} <= {e.kind for e in rows}
    finally:
        c.stop()

def test_sampling_error_and_callback_overflow_visible(tmp_path):
    from monitor.agent.collector import Collector
    c=Collector(tmp_path,lambda e: True)
    c.process(FileModifiedEvent(str(tmp_path/'gone')))
    assert c.collection_errors == 1
    for _ in range(1001):
        c.on_any_event(FileModifiedEvent(str(tmp_path/'gone')))
    assert c.dropped_events == 1

def test_stop_durably_accounts_for_queued_events(tmp_path):
    from monitor.agent.collector import Collector
    from monitor.agent.spool import Spool
    spool=Spool(tmp_path/'queue.db')
    c=Collector(tmp_path,spool.enqueue,spool.increment)
    # Queue accepted notifications without a worker, then request graceful shutdown.
    for i in range(5):c.on_any_event(FileModifiedEvent(str(tmp_path/f'{i}.txt')))
    c.stop()
    assert spool.stats()['queue_depth']+spool.stats()['dropped_events']==5
