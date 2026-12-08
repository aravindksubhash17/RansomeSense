"""Real disposable files and SQLite; baseline coverage, not malware efficacy."""
from datetime import timedelta
import json
import os
import time

import httpx
import pytest
from watchdog.events import DirMovedEvent, FileDeletedEvent, FileModifiedEvent, FileMovedEvent

from monitor.agent.collector import Collector
from monitor.agent.spool import Spool
from monitor.agent.transport import Sender
from monitor.contracts import Heartbeat, utcnow
from monitor.server.db import Store


LOW = b'a' * 4096
HIGH = bytes(range(256)) * 16


def eventually(check, seconds=8):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if check():
            return
        time.sleep(.01)
    assert check(), 'Timed out waiting for baseline/collector work'


def make_collector(root, spool):
    return Collector(root, spool.enqueue, spool.increment,
                     sample_report=spool.record_sample,
                     recovery_paths=spool.sampling_issues(), baseline_store=spool)


def warm(root, spool):
    """Use the real startup path, then stop the watcher for deterministic inputs."""
    collector = make_collector(root, spool)
    collector.start()
    try:
        eventually(lambda: collector.baseline_scan_complete.is_set())
    finally:
        collector.stop()
    return collector


def fixture(tmp_path, count=1):
    root = tmp_path/'watched'
    root.mkdir()
    for index in range(count):
        (root/f'{index}.txt').write_bytes(LOW)
    return root, Spool(tmp_path/'spool.db')


@pytest.mark.parametrize('restart', [False, True])
def test_preexisting_file_overwrites_alert_after_startup_or_restart(tmp_path, restart):
    root, spool = fixture(tmp_path, 60)
    collector = warm(root, spool)
    assert spool.stats()['queue_depth'] == 0  # Scanning is not live telemetry.
    if restart:
        spool = Spool(tmp_path/'spool.db')
        collector = warm(root, spool)
        assert spool.stats()['baseline_reused'] == 60
    assert spool.stats()['baseline_files'] == 60
    for path in root.iterdir():
        path.write_bytes(HIGH)
        collector.process(FileModifiedEvent(str(path)))
    rows = spool.peek()
    assert len(rows) == 60
    assert all(row.entropy_delta == 8 for row in rows)
    store = Store(tmp_path/'server.db')
    store.provision_endpoint('baseline-test')
    now = utcnow()
    store.ingest('baseline-test', rows, now)
    store.close_due_windows(now + timedelta(seconds=20))
    with store.connection() as db:
        alerts = [json.loads(row['payload']) for row in db.execute('SELECT payload FROM alerts')]
    assert len(alerts) == 1 and alerts[0]['score'] == 60


def test_live_watcher_detects_first_overwrite_after_real_restart(tmp_path):
    root, spool = fixture(tmp_path)
    warm(root, spool)
    collector = make_collector(root, Spool(tmp_path/'spool.db'))
    collector.start()
    try:
        eventually(lambda: collector.baseline_scan_complete.is_set())
        (root/'0.txt').write_bytes(HIGH)
        eventually(lambda: any(row.entropy_delta == 8 for row in spool.peek()))
    finally:
        collector.stop()
    assert spool.stats()['baseline_reused'] == 1


@pytest.mark.parametrize('change', ['same_file', 'same_file_restored_mtime', 'replacement'])
def test_offline_changes_are_reseeded_without_old_entropy_evidence(tmp_path, change):
    root, spool = fixture(tmp_path)
    path = root/'0.txt'
    warm(root, spool)
    before = path.stat()
    if change == 'replacement':
        replacement = tmp_path/'replacement.txt'
        replacement.write_bytes(HIGH)
        replacement.replace(path)
        assert path.stat().st_ino != before.st_ino
    else:
        path.write_bytes(HIGH)
    if change != 'same_file':
        os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns))
    collector = warm(root, Spool(tmp_path/'spool.db'))
    assert spool.stats()['baseline_reused'] == 0
    assert spool.stats()['queue_depth'] == 0
    path.write_bytes(LOW)
    collector.process(FileModifiedEvent(str(path)))
    assert spool.peek()[-1].entropy_delta == -8


def test_online_replacement_does_not_inherit_previous_occupants_baseline(tmp_path):
    root, spool = fixture(tmp_path)
    collector = warm(root, spool)
    path = root/'0.txt'
    replacement = tmp_path/'new.txt'
    replacement.write_bytes(HIGH)
    replacement.replace(path)
    # A watcher may report only a modification for an atomic replacement.
    collector.process(FileModifiedEvent(str(path)))
    assert spool.peek()[-1].entropy_delta is None
    path.write_bytes(LOW)
    collector.process(FileModifiedEvent(str(path)))
    assert spool.peek()[-1].entropy_delta == -8


def test_updated_live_baseline_survives_restart(tmp_path):
    root, spool = fixture(tmp_path)
    collector = warm(root, spool)
    path = root/'0.txt'
    path.write_bytes(HIGH)
    collector.process(FileModifiedEvent(str(path)))
    spool.ack([row.event_id for row in spool.peek()])
    collector = warm(root, Spool(tmp_path/'spool.db'))
    assert spool.stats()['baseline_reused'] == 1
    path.write_bytes(LOW)
    collector.process(FileModifiedEvent(str(path)))
    assert spool.peek()[-1].entropy_delta == -8


def test_completed_scan_prunes_missing_files_and_recreation_starts_fresh(tmp_path):
    root, spool = fixture(tmp_path)
    warm(root, spool)
    path = root/'0.txt'
    path.unlink()
    collector = warm(root, spool)
    assert spool.stats()['baseline_files'] == 0
    with spool.connection() as db:
        assert db.execute('SELECT COUNT(*) FROM baselines').fetchone()[0] == 0
    path.write_bytes(HIGH)
    collector.process(FileModifiedEvent(str(path)))
    assert spool.peek()[-1].entropy_delta is None


def test_memory_cache_eviction_keeps_disk_backed_coverage(tmp_path, monkeypatch):
    from monitor.agent.baselines import Baselines
    monkeypatch.setattr(Baselines, 'MAX_MEMORY', 2)
    root, spool = fixture(tmp_path, 5)
    collector = warm(root, spool)
    assert spool.stats()['baseline_files'] == 5
    for index in range(5):
        path = root/f'{index}.txt'
        path.write_bytes(HIGH)
        collector.process(FileModifiedEvent(str(path)))
    assert [row.entropy_delta for row in spool.peek()] == [8, 8, 8, 8, 8]


def test_baselines_cannot_cross_watched_roots(tmp_path):
    root, spool = fixture(tmp_path)
    warm(root, spool)
    other = tmp_path/'other'
    other.mkdir()
    path = other/'0.txt'
    path.write_bytes(HIGH)
    collector = warm(other, spool)
    assert spool.stats()['baseline_reused'] == 0
    path.write_bytes(LOW)
    collector.process(FileModifiedEvent(str(path)))
    assert spool.peek()[-1].entropy_delta == -8


@pytest.mark.parametrize('kind', ['deleted', 'moved'])
def test_removal_discards_persisted_baseline_immediately(tmp_path, kind):
    root, spool = fixture(tmp_path)
    collector = warm(root, spool)
    path = root/'0.txt'
    if kind == 'deleted':
        path.unlink()
        event = FileDeletedEvent(str(path))
    else:
        destination = tmp_path/'outside.txt'
        path.rename(destination)
        event = FileMovedEvent(str(path), str(destination))
    collector.process(event)
    assert spool.stats()['baseline_files'] == 0


def test_startup_retries_seed_coverage_without_fabricating_events(tmp_path, monkeypatch):
    from monitor.agent import collector as module
    from monitor.agent.sampling import SampleResult
    root, spool = fixture(tmp_path)
    original = module.sample_file
    attempts = 0

    def transient(root, path):
        nonlocal attempts
        attempts += 1
        return SampleResult() if attempts == 1 else original(root, path)

    monkeypatch.setattr(module, 'sample_file', transient)
    collector = make_collector(root, spool)
    collector.start()
    try:
        eventually(lambda: spool.stats()['baseline_files'] == 1)
        eventually(lambda: collector.baseline_scan_complete.is_set())
    finally:
        collector.stop()
    assert spool.stats()['queue_depth'] == 0
    assert spool.stats()['active_sampling_errors'] == 0
    assert spool.stats()['baseline_status'] == 'ready'


def test_unsafe_startup_file_keeps_coverage_partial(tmp_path, monkeypatch):
    from monitor.agent import sampling
    root, spool = fixture(tmp_path)
    monkeypatch.setattr(sampling, 'no_reparse', lambda *args: False)
    warm(root, spool)
    assert spool.stats()['baseline_files'] == 0
    assert spool.stats()['baseline_status'] == 'partial'
    assert spool.stats()['active_sampling_errors'] == 1
    assert spool.stats()['queue_depth'] == 0


def test_coverage_health_is_sent_and_recovers_after_warmup(tmp_path):
    root, spool = fixture(tmp_path)
    collector = make_collector(root, spool)
    sent = []

    def capture(request):
        sent.append(Heartbeat.model_validate(json.loads(request.content)))
        return httpx.Response(200)

    with httpx.Client(transport=httpx.MockTransport(capture)) as client:
        sender = Sender(spool, 'http://localhost', 'test-one', 'secret', client=client)
        assert sender.heartbeat()
        assert sent[-1].baseline_status == 'warming_up' and sent[-1].degraded
        collector.start()
        try:
            eventually(lambda: collector.baseline_scan_complete.is_set())
            assert sender.heartbeat()
            assert sent[-1].baseline_status == 'ready' and not sent[-1].degraded
            assert sent[-1].baseline_files == 1 and sent[-1].baseline_scanned == 1
        finally:
            collector.stop()


def test_digest_rejects_stale_content_even_when_saved_version_metadata_matches(tmp_path):
    from monitor.agent.sampling import sample_file
    root, spool = fixture(tmp_path)
    warm(root, spool)
    path = root/'0.txt'
    path.write_bytes(HIGH)
    current = sample_file(root, path.name).fingerprint
    # Isolate the digest check from the independent version/identity checks.
    with spool.connection() as db:
        payload = json.loads(db.execute('SELECT payload FROM baselines').fetchone()[0])
        for name in ('identity', 'size', 'mtime_ns', 'ctime_ns'):
            payload['fingerprint'][name] = getattr(current, name)
        db.execute('UPDATE baselines SET payload=?', (json.dumps(payload),))
    collector = warm(root, spool)
    assert spool.stats()['baseline_reused'] == 0
    path.write_bytes(LOW)
    collector.process(FileModifiedEvent(str(path)))
    assert spool.peek()[-1].entropy_delta == -8


def test_notification_before_its_scan_turn_does_not_trust_unvalidated_disk_state(tmp_path):
    root, spool = fixture(tmp_path)
    warm(root, spool)
    path = root/'0.txt'
    path.write_bytes(HIGH)  # Changed while the previous collector was stopped.
    collector = make_collector(root, spool)
    collector.on_any_event(FileModifiedEvent(str(path)))
    collector.start()
    try:
        eventually(lambda: collector.baseline_scan_complete.is_set())
        eventually(lambda: spool.stats()['queue_depth'] == 1)
    finally:
        collector.stop()
    assert spool.peek()[0].entropy_delta is None
    path.write_bytes(LOW)
    collector.process(FileModifiedEvent(str(path)))
    assert spool.peek()[-1].entropy_delta == -8


def test_interrupted_scan_retains_unvisited_records_for_next_restart(tmp_path, monkeypatch):
    from monitor.agent import collector as module
    root, spool = fixture(tmp_path, 3)
    warm(root, spool)
    collector = make_collector(root, spool)
    original = module.sample_file

    def stop_after_one(root, path):
        result = original(root, path)
        collector.stopping.set()
        return result

    monkeypatch.setattr(module, 'sample_file', stop_after_one)
    collector.start()
    try:
        eventually(lambda: spool.stats()['baseline_status'] == 'interrupted')
    finally:
        collector.stop()
    assert not collector.baseline_scan_complete.is_set()
    assert spool.stats()['baseline_files'] == 1
    with spool.connection() as db:
        assert db.execute('SELECT COUNT(*) FROM baselines').fetchone()[0] == 3
    monkeypatch.setattr(module, 'sample_file', original)
    warm(root, spool)
    assert spool.stats()['baseline_reused'] == 3
    assert spool.stats()['baseline_status'] == 'ready'


def test_unreadable_subtree_reports_partial_scan_instead_of_complete_coverage(tmp_path, monkeypatch):
    from monitor.agent import scan
    root, spool = fixture(tmp_path)
    blocked = root/'blocked'
    blocked.mkdir()
    (blocked/'hidden.txt').write_bytes(LOW)
    original = scan.os.scandir

    def deny_directory(path):
        if str(path) == str(blocked):
            raise PermissionError('simulated unreadable directory')
        return original(path)

    # The external filesystem error is injected; traversal and health remain real.
    monkeypatch.setattr(scan.os, 'scandir', deny_directory)
    warm(root, spool)
    stats = spool.stats()
    assert stats['baseline_status'] == 'partial'
    assert stats['baseline_scan_errors'] == 1
    assert stats['baseline_files'] == 1
    assert stats['queue_depth'] == 0


@pytest.mark.skipif(os.name != 'nt', reason='Windows last-access notification regression')
def test_startup_read_of_aged_file_is_silent_but_real_write_is_reported(tmp_path):
    root, spool = fixture(tmp_path)
    path = root/'0.txt'
    week_ago = time.time() - 7*24*3600
    os.utime(path, (week_ago, week_ago))
    collector = make_collector(root, spool)
    collector.start()
    try:
        eventually(lambda: collector.baseline_scan_complete.is_set())
        time.sleep(.4)  # Observe absence through the native watcher's dispatch interval.
        assert spool.peek() == []
        path.write_bytes(HIGH)
        eventually(lambda: any(row.entropy_delta == 8 for row in spool.peek()))
    finally:
        collector.stop()


def test_distinct_unicode_names_keep_separate_coverage_and_sampling_health(tmp_path):
    root, spool = fixture(tmp_path, 0)
    names = ['strasse.txt', 'stra\u00dfe.txt']
    for name in names:
        (root/name).write_bytes(LOW)
    collector = warm(root, spool)
    assert spool.stats()['baseline_files'] == 2
    for name in names:
        (root/name).write_bytes(HIGH)
        collector.process(FileModifiedEvent(str(root/name)))
        spool.record_sample(name, 'unavailable')
    assert [row.entropy_delta for row in spool.peek()] == [8, 8]
    assert spool.stats()['active_sampling_errors'] == 2
    spool.record_sample(names[0], 'ok')
    assert list(spool.sampling_issues()) == [names[1]]


def test_directory_move_out_removes_descendant_coverage_with_real_watcher(tmp_path):
    root, spool = fixture(tmp_path, 0)
    folder = root/'sub'
    folder.mkdir()
    for index in range(2):
        (folder/f'{index}.txt').write_bytes(LOW)
    sibling = root/'submarine.txt'
    sibling.write_bytes(LOW)
    collector = make_collector(root, spool)
    collector.start()
    try:
        eventually(lambda: collector.baseline_scan_complete.is_set())
        assert spool.stats()['baseline_files'] == 3
        folder.rename(tmp_path/'outside')
        eventually(lambda: spool.stats()['baseline_files'] == 1)
    finally:
        collector.stop()


def test_directory_removal_cancels_descendant_issues_and_retries_only(tmp_path):
    root, spool = fixture(tmp_path, 0)
    folder = root/'sub'
    folder.mkdir()
    sibling = root/'submarine'
    sibling.mkdir()
    collector = make_collector(root, spool)
    collector.process(FileModifiedEvent(str(folder/'missing.txt')))
    collector.process(FileModifiedEvent(str(sibling/'missing.txt')))
    folder.rename(tmp_path/'outside')
    collector.process(DirMovedEvent(str(folder), str(tmp_path/'outside')))
    assert list(spool.sampling_issues()) == ['submarine/missing.txt']
    collector.stop()
    by_path = {row.path: row for row in spool.peek()}
    assert by_path['sub/missing.txt'].sample_status == 'superseded'
    assert by_path['submarine/missing.txt'].sample_status == 'shutdown_unsampled'


def test_equal_timestamps_do_not_let_old_retry_replace_newer_baseline(tmp_path):
    root, spool = fixture(tmp_path, 0)
    collector = make_collector(root, spool)
    path = root/'0.txt'
    timestamp = utcnow()
    collector.process(FileModifiedEvent(str(path)), timestamp)
    path.write_bytes(HIGH)
    collector.process(FileModifiedEvent(str(path)), timestamp)
    path.write_bytes(LOW)
    collector.start()
    try:
        eventually(lambda: spool.stats()['queue_depth'] == 2)
    finally:
        collector.stop()
    assert spool.peek()[1].entropy_delta is None
    collector.process(FileModifiedEvent(str(path)))
    assert spool.peek()[-1].entropy_delta == -8


def test_due_sampling_retry_recovers_while_live_queue_stays_busy(tmp_path):
    root, _ = fixture(tmp_path, 0)
    busy = root/'busy.txt'
    busy.write_bytes(LOW)
    missing = root/'retry.txt'
    rows = []

    def emit(row):
        rows.append(row)
        if row.path == 'busy.txt' and not collector.stopping.is_set():
            collector.on_any_event(FileModifiedEvent(str(busy)))

    collector = Collector(root, emit)
    collector.process(FileModifiedEvent(str(missing)))
    missing.write_bytes(HIGH)
    collector.on_any_event(FileModifiedEvent(str(busy)))
    collector.start()
    try:
        eventually(lambda: any(row.path == 'retry.txt' and row.sample_status == 'ok' for row in rows), 2)
    finally:
        collector.stop()


def test_legacy_sampling_keys_migrate_without_collapsing_distinct_names(tmp_path):
    spool = Spool(tmp_path/'spool.db')
    with spool.connection() as db:
        db.execute('DELETE FROM sampling_issues')
        db.execute('PRAGMA user_version=0')
        db.execute('INSERT INTO sampling_issues VALUES(?,?)', ('strasse.txt', 'stra\u00dfe.txt'))
    restarted = Spool(tmp_path/'spool.db')
    restarted.record_sample('strasse.txt', 'unavailable')
    assert restarted.stats()['active_sampling_errors'] == 2
    restarted.record_sample('stra\u00dfe.txt', 'ok')
    assert list(restarted.sampling_issues()) == ['strasse.txt']
