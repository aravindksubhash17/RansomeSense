"""Recovery preserves real notifications and separates current from past errors."""
from contextlib import contextmanager
import json
import time

import httpx
from watchdog.events import FileDeletedEvent, FileModifiedEvent, FileMovedEvent

from monitor.agent.collector import Collector
from monitor.agent.spool import Spool
from monitor.agent.transport import Sender
from monitor.contracts import Heartbeat, utcnow


def eventually(check, timeout=2):
    deadline = time.monotonic()+timeout
    while time.monotonic() < deadline:
        if check():
            return
        time.sleep(.01)
    assert check()


@contextmanager
def running(collector):
    collector.start()
    try:
        yield collector
    finally:
        collector.stop()


def test_unavailable_sample_recovers_without_a_second_notification(tmp_path):
    rows = []
    collector = Collector(tmp_path, rows.append)
    path = tmp_path/'appears.txt'
    observed = utcnow()
    collector.process(FileModifiedEvent(str(path)), observed)
    path.write_bytes(bytes(range(256)))
    with running(collector):
        eventually(lambda: len(rows) == 1 and rows[0].sample_status == 'ok')
    assert len(rows) == 1
    assert rows[0].observed_at == observed
    assert rows[0].entropy == 8
    assert collector.collection_errors == 1


def test_missing_sample_stops_retrying_and_keeps_metadata(tmp_path, monkeypatch):
    from monitor.agent import collector as module
    original = module.sample_file
    attempts = []

    def sample(root, path):
        attempts.append(path)
        return original(root, path)

    monkeypatch.setattr(module, 'sample_file', sample)
    rows = []
    collector = Collector(tmp_path, rows.append)
    collector.process(FileModifiedEvent(str(tmp_path/'missing.txt')))
    with running(collector):
        eventually(lambda: len(rows) == 1)
    assert len(attempts) == 4
    assert len(rows) == 1 and rows[0].sample_status == 'unavailable'
    assert rows[0].entropy is None


def test_retry_does_not_block_another_file(tmp_path):
    rows = []
    collector = Collector(tmp_path, rows.append)
    ready = tmp_path/'ready.txt'
    ready.write_text('ready')
    collector.process(FileModifiedEvent(str(tmp_path/'missing.txt')))
    collector.process(FileModifiedEvent(str(ready)))
    assert rows[0].path == 'ready.txt' and rows[0].sample_status == 'ok'
    collector.stop()
    assert len(rows) == 2


def test_stop_persists_pending_retry_once_with_original_time(tmp_path):
    rows = []
    collector = Collector(tmp_path, rows.append)
    observed = utcnow()
    collector.process(FileModifiedEvent(str(tmp_path/'missing.txt')), observed)
    collector.stop()
    assert len(rows) == 1
    assert rows[0].sample_status == 'shutdown_unsampled'
    assert rows[0].observed_at == observed


def test_unsafe_sample_is_not_retried(tmp_path, monkeypatch):
    from monitor.agent import sampling
    attempts = []
    (tmp_path/'unsafe.txt').write_bytes(b'contents')

    def reject(path, root):
        attempts.append(path)
        return False

    monkeypatch.setattr(sampling, 'no_reparse', reject)
    rows = []
    collector = Collector(tmp_path, rows.append)
    collector.process(FileModifiedEvent(str(tmp_path/'unsafe.txt')))
    collector.stop()
    assert len(attempts) == 1
    assert len(rows) == 1 and rows[0].sample_status == 'unsafe_path'
    assert rows[0].entropy is None


def test_health_recovers_but_historical_errors_survive_restart(tmp_path):
    spool_path = tmp_path/'spool.db'
    spool = Spool(spool_path)
    spool.increment('collection_errors')
    spool.record_sample('folder/locked.txt', 'unavailable')
    sent = []

    def capture(request):
        sent.append(Heartbeat.model_validate(json.loads(request.content)))
        return httpx.Response(200)

    with httpx.Client(transport=httpx.MockTransport(capture)) as client:
        sender = Sender(spool, 'http://localhost', 'test-one', 'test-secret', client=client)
        assert sender.heartbeat()
        assert sent[-1].degraded and sent[-1].active_sampling_errors == 1
        restarted = Spool(spool_path)
        restarted.record_sample('FOLDER/LOCKED.TXT', 'ok')
        restarted.record_sample('folder/locked.txt', 'ok')
        assert sender.heartbeat()
        assert not sent[-1].degraded
        assert sent[-1].collection_errors == 1
        assert sent[-1].active_sampling_errors == 0
        assert sent[-1].recovered_samples == 1


def test_retry_updates_persisted_sampling_health(tmp_path):
    root = tmp_path/'watched'; root.mkdir()
    spool = Spool(tmp_path/'spool.db')
    collector = Collector(root, spool.enqueue, spool.increment, sample_report=spool.record_sample)
    path = root/'appears.txt'
    collector.process(FileModifiedEvent(str(path)))
    assert spool.stats()['active_sampling_errors'] == 1
    path.write_text('available now')
    with running(collector):
        eventually(lambda: spool.stats()['queue_depth'] == 1)
    stats = spool.stats()
    assert stats['active_sampling_errors'] == 0 and stats['recovered_samples'] == 1
    assert stats['collection_errors'] == 1
    assert spool.peek()[0].sample_status == 'ok'


def test_restart_rechecks_unresolved_samples_without_fabricating_events(tmp_path):
    root = tmp_path/'watched'; root.mkdir()
    (root/'restored.txt').write_text('available after restart')
    spool = Spool(tmp_path/'spool.db')
    spool.record_sample('restored.txt', 'unavailable')
    restarted = Spool(tmp_path/'spool.db')
    collector = Collector(root, restarted.enqueue, restarted.increment,
                          sample_report=restarted.record_sample,
                          recovery_paths=restarted.sampling_issues())
    with running(collector):
        eventually(lambda: restarted.stats()['active_sampling_errors'] == 0)
    assert restarted.stats()['recovered_samples'] == 1
    assert restarted.stats()['queue_depth'] == 0


def test_deleted_file_resolves_its_sampling_issue(tmp_path):
    root = tmp_path/'watched'; root.mkdir()
    spool = Spool(tmp_path/'spool.db')
    spool.record_sample('gone.txt', 'unavailable')
    collector = Collector(root, spool.enqueue, spool.increment, sample_report=spool.record_sample)
    collector.process(FileDeletedEvent(str(root/'gone.txt')))
    assert spool.stats()['active_sampling_errors'] == 0
    assert spool.stats()['recovered_samples'] == 0
    assert spool.peek()[0].kind == 'deleted'


def test_late_retry_does_not_replace_a_newer_entropy_baseline(tmp_path):
    rows = []
    collector = Collector(tmp_path, rows.append)
    path = tmp_path/'appears.txt'
    old = utcnow()
    collector.process(FileModifiedEvent(str(path)), old)
    path.write_bytes(bytes(range(256)))
    collector.process(FileModifiedEvent(str(path)))
    with running(collector):
        eventually(lambda: len(rows) == 2)
    recovered = next(row for row in rows if row.observed_at == old)
    assert recovered.sample_status == 'ok' and recovered.entropy_delta is None
    path.write_bytes(b'a'*256)
    collector.process(FileModifiedEvent(str(path)))
    assert rows[-1].entropy_delta == -8


def test_delete_during_retry_does_not_reopen_a_resolved_issue(tmp_path):
    root = tmp_path/'watched'; root.mkdir()
    spool = Spool(tmp_path/'spool.db')
    collector = Collector(root, spool.enqueue, spool.increment, sample_report=spool.record_sample)
    path = root/'gone.txt'
    collector.process(FileModifiedEvent(str(path)))
    collector.process(FileDeletedEvent(str(path)))
    with running(collector):
        eventually(lambda: spool.stats()['queue_depth'] == 2)
    assert spool.stats()['active_sampling_errors'] == 0
    assert {row.kind for row in spool.peek()} == {'modified', 'deleted'}


def test_retry_capacity_and_shutdown_preserve_all_notifications(tmp_path, monkeypatch):
    monkeypatch.setattr(Collector, 'MAX_PENDING_SAMPLES', 2)
    rows = []
    collector = Collector(tmp_path, rows.append)
    for index in range(4):
        collector.process(FileModifiedEvent(str(tmp_path/f'missing-{index}.txt')))
    assert len(rows) == 2
    collector.stop()
    assert len(rows) == 4 and len({row.event_id for row in rows}) == 4


def test_replacing_destination_cancels_its_older_sample_retry(tmp_path):
    rows = []
    collector = Collector(tmp_path, rows.append)
    destination = tmp_path/'existing.txt'
    old = utcnow()
    collector.process(FileModifiedEvent(str(destination)), old)
    source = tmp_path/'new.txt'
    source.write_bytes(bytes(range(256)))
    source.replace(destination)
    collector.process(FileMovedEvent(str(source), str(destination)))
    with running(collector):
        eventually(lambda: len(rows) == 2)
    original = next(row for row in rows if row.observed_at == old)
    assert original.sample_status == 'superseded' and original.entropy is None
    replacement = next(row for row in rows if row.kind == 'moved')
    assert replacement.sample_status == 'ok' and replacement.entropy == 8


def test_restart_recovery_visits_tail_beyond_worker_capacity(tmp_path, monkeypatch):
    monkeypatch.setattr(Collector, 'MAX_PENDING_SAMPLES', 2)
    root = tmp_path/'watched'; root.mkdir()
    spool = Spool(tmp_path/'spool.db')
    # Unsafe prefix paths remain unresolved, occupying the first scan page.
    for name in ('../outside-a', '../outside-b', 'restored.txt'):
        spool.record_sample(name, 'unsafe_path' if name.startswith('..') else 'unavailable')
    (root/'restored.txt').write_text('readable')
    collector = Collector(root, spool.enqueue, spool.increment,
                          sample_report=spool.record_sample,
                          recovery_paths=spool.sampling_issues(limit=2))
    with running(collector):
        eventually(lambda: spool.stats()['recovered_samples'] == 1)
    assert spool.stats()['active_sampling_errors'] == 2
    assert spool.stats()['queue_depth'] == 0
