from datetime import datetime, timedelta, timezone
from uuid import uuid4

import pytest

from monitor.contracts import Event
from monitor.server.features import extract_features

BASE = datetime(2026,12,7,tzinfo=timezone.utc)


def record(seconds, **changes):
    event = dict(event_id=uuid4(),observed_at=BASE+timedelta(seconds=seconds),kind='modified',path='docs/a.txt')
    event.update(changes)
    return {'received_at':(BASE+timedelta(seconds=seconds)).isoformat(), 'event':Event(**event).model_dump(mode='json')}


def test_native_features_are_exact_server_values_and_nulls_stay_missing():
    from monitor.dataset.schema import native_features, FEATURE_NAMES
    events = [Event.model_validate(record(1,entropy=7.,entropy_delta=2.)['event']),
              Event.model_validate(record(2,path='docs/b.txt')['event'])]
    original = extract_features(events)
    actual = native_features(events)
    assert tuple(actual) == FEATURE_NAMES
    assert all(actual[k] == original[k] for k in FEATURE_NAMES if k!='modified_entropy_increase_files')
    assert actual['modified_entropy_increase_files'] == 1
    assert native_features([events[1]])['entropy_mean'] is None
    assert native_features([events[1]])['positive_entropy_delta'] is None


def test_complete_rolling_windows_use_receipt_time_and_exclude_replay_or_delayed():
    from monitor.dataset.schema import make_windows
    records = [record(0),record(10,path='docs/b.txt'),record(10.1,path='docs/c.txt'),
               record(9,source='replay'),record(8,observed_at=BASE-timedelta(seconds=40))]
    rows = make_windows(records, start=BASE, end=BASE+timedelta(seconds=11), source_kind='simulated_attack')
    assert len(rows) == 3
    assert rows[0]['total'] == 2  # both endpoints of [0,10] included
    assert rows[1]['total'] == 2  # [0.5,10.5] includes b and c
    assert rows[0]['excluded_events'] == 2
    assert all(r['target_behavior']==1 and r['label_provenance']=='attack_simulation' for r in rows)
    assert rows[0]['window_start'] == BASE.isoformat()
    assert make_windows([],start=BASE,end=BASE+timedelta(seconds=9),source_kind='controlled_benign') == []


def test_simulation_provenance_is_preserved_for_idle_windows_and_unknown_labels_rejected():
    from monitor.dataset.schema import make_windows
    row = make_windows([],start=BASE,end=BASE+timedelta(seconds=10),source_kind='simulated_attack')[0]
    assert row['target_behavior']==0 and row['label_provenance']=='controlled_idle'
    assert row['source_kind']=='simulated_attack'
    with pytest.raises(ValueError,match='source kind'):
        make_windows([],start=BASE,end=BASE+timedelta(seconds=10),source_kind='real_ransomware')


def test_duplicate_ids_naive_receipts_and_outside_recording_fail():
    from monitor.dataset.schema import make_windows
    args=dict(start=BASE,end=BASE+timedelta(seconds=12),source_kind='controlled_benign')
    value=record(1)
    with pytest.raises(ValueError,match='Duplicate'):
        make_windows([value,value],**args)
    with pytest.raises(ValueError,match='timezone'):
        make_windows([dict(value,received_at='2026-12-07T00:00:01')],**args)
    with pytest.raises(ValueError,match='recording'):
        make_windows([record(-1)],**args)


def test_family_partitions_hold_all_variants_out_together():
    from monitor.dataset.schema import family_partitions, SCENARIOS
    parts=family_partitions(42)
    assert parts==family_partitions(42)
    assert set(parts)==set(SCENARIOS)
    for partition in ('train','validation','test'):
        kinds={SCENARIOS[name] for name,p in parts.items() if p==partition}
        assert kinds=={'controlled_benign','simulated_attack'}
