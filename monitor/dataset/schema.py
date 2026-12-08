from datetime import datetime, timedelta, timezone
import random

from monitor.contracts import Event
from monitor.server.features import extract_features

PROFILE = 'sentinel_collector_v1'
FEATURE_NAMES = ('total','created','modified','modified_files','deleted','renamed',
                 'unique_files','directories','modification_rate','rename_rate',
                 'extension_changes','entropy_mean','positive_entropy_delta',
                 'comparable_samples','modified_entropy_increase_files')
SCENARIOS = {
    'document_edits':'controlled_benign', 'bulk_copy':'controlled_benign',
    'bulk_rename':'controlled_benign', 'archive_creation':'controlled_benign',
    'backup_overwrite':'controlled_benign', 'cache_churn':'controlled_benign',
    'random_overwrite':'simulated_attack', 'overwrite_rename':'simulated_attack',
    'delete_recreate':'simulated_attack', 'partial_overwrite':'simulated_attack',
}
WINDOW_SECONDS = 10
STRIDE_SECONDS = .5


def native_features(events):
    original = extract_features(events)
    original['modified_entropy_increase_files'] = sum(v>=1. for v in original['modified_entropy_increases'])
    return {name:original[name] for name in FEATURE_NAMES}


def aware(value):
    result = datetime.fromisoformat(value) if isinstance(value,str) else value
    if not isinstance(result,datetime) or result.tzinfo is None or result.utcoffset() is None:
        raise ValueError('An explicit timezone is required')
    return result.astimezone(timezone.utc)


def make_windows(records, *, start, end, source_kind):
    if source_kind not in set(SCENARIOS.values()):
        raise ValueError('Unknown source kind; real malware labels cannot be inferred')
    start, end = aware(start), aware(end)
    if end < start or (end-start).total_seconds()>3600:
        raise ValueError('Invalid bounded recording interval')
    parsed, seen = [], set()
    for record in records:
        if set(record) != {'received_at','event'}:
            raise ValueError('Unexpected raw record schema')
        received = aware(record['received_at'])
        event = Event.model_validate(record['event'])
        if event.event_id in seen:
            raise ValueError('Duplicate event ID in recording')
        seen.add(event.event_id)
        if not start <= received <= end:
            raise ValueError('Receipt is outside recording interval')
        lag = (received-event.observed_at).total_seconds()
        eligible = event.source=='live' and -30 <= lag <= 30
        parsed.append((received,event,eligible))
    rows = []
    right = start+timedelta(seconds=WINDOW_SECONDS)
    while right <= end:
        left = right-timedelta(seconds=WINDOW_SECONDS)
        included = [(event,eligible) for received,event,eligible in parsed if left<=received<=right]
        events = [event for event,eligible in included if eligible]
        target = int(source_kind=='simulated_attack' and bool(events))
        provenance = 'controlled_idle' if not events else 'attack_simulation' if target else 'controlled_benign'
        rows.append(dict(window_start=left.isoformat(),window_end=right.isoformat(),
                         target_behavior=target,label_provenance=provenance,source_kind=source_kind,
                         excluded_events=sum(not eligible for _,eligible in included), **native_features(events)))
        right += timedelta(seconds=STRIDE_SECONDS)
    return rows


def family_partitions(seed=20261207):
    rng = random.Random(seed)
    result = {}
    for kind in ('controlled_benign','simulated_attack'):
        names = sorted(name for name,value in SCENARIOS.items() if value==kind)
        rng.shuffle(names)
        for i,name in enumerate(names):
            result[name] = 'test' if i==0 else 'validation' if i==1 else 'train'
    return result
