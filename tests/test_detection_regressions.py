"""Behavioral regressions; synthetic telemetry, never a malware efficacy claim."""
from datetime import datetime, timedelta, timezone
import json

import pytest

from conftest import event
from monitor.contracts import Event
from monitor.server.db import Store


BASE = datetime(2026, 12, 7, 12, 0, tzinfo=timezone.utc)


def ingest(store, count, offset, *, kind='moved', endpoint='test-one',
           same_path=False, entropy_delta=None, source='live', lag=0):
    received = BASE + timedelta(seconds=offset)
    rows = []
    for i in range(count):
        name = 'same' if same_path else f'{offset}-{i}'
        values = dict(kind=kind, path=f'{name}.txt',
                      observed_at=received-timedelta(seconds=lag), source=source)
        if kind == 'moved':
            values['dest_path'] = f'{name}.changed'
        if entropy_delta is not None:
            values.update(entropy=7.8, entropy_delta=entropy_delta, sample_status='ok')
        rows.append(Event(**event(**values)))
    store.ingest(endpoint, rows, received)


def alerts(store):
    with store.connection() as db:
        return [json.loads(row['payload']) for row in db.execute('SELECT payload FROM alerts ORDER BY seq')]


def test_bulk_in_place_modifications_with_entropy_rises_alert(setup):
    store = setup[0].state.store
    ingest(store, 60, 1, kind='modified', entropy_delta=4)
    store.close_due_windows(BASE+timedelta(seconds=20))
    result = alerts(store)
    assert len(result) == 1
    assert result[0]['score'] >= 40
    assert result[0]['features']['modified_files'] == 60
    assert any(rule['signal'] == 'modified_files' for rule in result[0]['rules'])


@pytest.mark.parametrize('same_path,delta', [(False, 0), (True, 4), (False, None)])
def test_bulk_modification_requires_distinct_files_and_entropy_evidence(setup, same_path, delta):
    store = setup[0].state.store
    ingest(store, 60, 1, kind='modified', entropy_delta=delta, same_path=same_path)
    store.close_due_windows(BASE+timedelta(seconds=20))
    assert alerts(store) == []


def test_one_entropy_changing_file_cannot_escalate_unrelated_bulk_edits(setup):
    store = setup[0].state.store
    ingest(store, 60, 1, kind='modified', entropy_delta=0)
    ingest(store, 5, 1.1, kind='modified', same_path=True, entropy_delta=4)
    store.close_due_windows(BASE+timedelta(seconds=20))
    assert alerts(store) == []


@pytest.mark.parametrize('offset', [9.9, 19.9, 29.9])
def test_short_rename_burst_crossing_bucket_boundary_alerts(setup, offset):
    store = setup[0].state.store
    ingest(store, 15, offset)
    store.close_due_windows(BASE+timedelta(seconds=offset+0.1))
    assert alerts(store) == []
    ingest(store, 15, offset+0.2)
    store.close_due_windows(BASE+timedelta(seconds=offset+11))
    result = alerts(store)
    assert len(result) == 1
    assert result[0]['score'] == 75
    assert result[0]['features']['unique_files'] == 30
    assert result[0]['window_end']-result[0]['window_start'] == pytest.approx(10)


def test_evidence_more_than_ten_seconds_apart_is_not_combined(setup):
    store = setup[0].state.store
    ingest(store, 15, 1)
    ingest(store, 15, 12)
    store.close_due_windows(BASE+timedelta(seconds=30))
    assert alerts(store) == []


@pytest.mark.parametrize('source,lag', [('replay', 0), ('live', 31), ('live', -31)])
def test_excluded_history_cannot_complete_a_cross_boundary_burst(setup, source, lag):
    store = setup[0].state.store
    ingest(store, 15, 9.9, source=source, lag=lag)
    ingest(store, 15, 10.1)
    store.close_due_windows(BASE+timedelta(seconds=30))
    assert alerts(store) == []


def test_cross_boundary_evidence_stays_with_its_endpoint(setup):
    store = setup[0].state.store
    store.provision_endpoint('other')
    ingest(store, 15, 9.9)
    ingest(store, 15, 10.1, endpoint='other')
    store.close_due_windows(BASE+timedelta(seconds=30))
    assert alerts(store) == []


def test_alerted_evidence_is_not_reused_after_restart(setup):
    store = setup[0].state.store
    ingest(store, 30, 9.9)
    store.close_due_windows(BASE+timedelta(seconds=10))
    assert len(alerts(store)) == 1
    restarted = Store(setup[2].directory/'monitor.db')
    ingest(restarted, 1, 10.1, kind='modified')
    restarted.close_due_windows(BASE+timedelta(seconds=20))
    assert len(alerts(restarted)) == 1
    ingest(restarted, 30, 21)
    restarted.close_due_windows(BASE+timedelta(seconds=30))
    assert len(alerts(restarted)) == 2


def test_old_alert_without_sequence_marker_is_not_reused(setup):
    store = setup[0].state.store
    ingest(store, 30, 9.9)
    store.close_due_windows(BASE+timedelta(seconds=10))
    with store.connection() as db:
        row = db.execute('SELECT seq,payload FROM alerts').fetchone()
        payload = json.loads(row['payload'])
        payload.pop('last_event_seq', None)
        db.execute('UPDATE alerts SET payload=? WHERE seq=?', (json.dumps(payload), row['seq']))
    ingest(Store(setup[2].directory/'monitor.db'), 1, 10.1, kind='modified')
    store.close_due_windows(BASE+timedelta(seconds=20))
    assert len(alerts(store)) == 1


def test_receipt_order_dedup_survives_reversed_database_commit_order(setup):
    store = setup[0].state.store
    # A newer request can acquire SQLite's write lock before an older request.
    ingest(store, 30, 10.1)
    ingest(store, 30, 9.9)
    store.close_due_windows(BASE+timedelta(seconds=30))
    assert len(alerts(store)) == 2
    assert [row['features']['unique_files'] for row in alerts(store)] == [30, 30]


def test_old_fixed_window_alert_keeps_events_on_next_boundary(setup):
    store = setup[0].state.store
    ingest(store, 30, 9.9)
    store.close_due_windows(BASE+timedelta(seconds=10))
    with store.connection() as db:
        row = db.execute('SELECT seq,payload FROM alerts').fetchone()
        payload = json.loads(row['payload'])
        payload.pop('last_event_seq', None)
        payload['window_start'] = BASE.timestamp()
        payload['window_end'] = BASE.timestamp()+10
        db.execute('UPDATE alerts SET payload=? WHERE seq=?', (json.dumps(payload), row['seq']))
    ingest(store, 30, 10)
    store.close_due_windows(BASE+timedelta(seconds=20))
    assert len(alerts(store)) == 2
