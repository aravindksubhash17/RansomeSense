from datetime import datetime, timedelta, timezone
import json
from uuid import uuid4

import pytest

from monitor.contracts import Event


def fake_recording(scenario='random_overwrite'):
    from monitor.dataset.schema import SCENARIOS
    start=datetime(2026,12,7,tzinfo=timezone.utc)
    event=Event(event_id=uuid4(),observed_at=start+timedelta(seconds=2),kind='modified',path='set-0/owned.txt',
                entropy=7.9,entropy_delta=7.5,sample_status='ok')
    meta=dict(capture_id=uuid4().hex,scenario=scenario,source_kind=SCENARIOS[scenario],seed=1,
              started_at=start.isoformat(),finished_at=(start+timedelta(seconds=12)).isoformat(),
              fixture_count=8,workload=dict(scenario=scenario,source_kind=SCENARIOS[scenario],operations=1,real_malware=False),
              post_interval_events=[],
              quality=dict(training_eligible=True,reasons=[],health=dict(
                  dropped_events=0,active_sampling_errors=0,baseline_scan_errors=0,
                  collector_queue_at_stop=0,pending_samples_at_stop=0,collector_dropped_events=0,
                  events_after_interval=0,workload_overran=False,shutdown_incomplete=False,
                  observer_alive_at_end=True,emitters_alive_at_end=True,worker_alive_at_end=True,
                  baseline_status='ready')))
    records=[dict(received_at=(start+timedelta(seconds=2)).isoformat(),event=event.model_dump(mode='json'))]
    return meta,records


def test_export_and_verify_preserve_source_labels_and_missingness(tmp_path):
    from monitor.dataset.build import publish_dataset,verify_dataset
    from monitor.dataset.schema import SCENARIOS
    captures=[fake_recording(s) for s in SCENARIOS]
    out=tmp_path/'data'
    publish_dataset(out,captures,seed=42)
    report=verify_dataset(out)
    assert report['verified'] is True and report['recordings']==10 and report['rows']==50
    manifest=json.loads((out/'manifest.json').read_text())
    assert manifest['real_ransomware_captures']==0
    assert manifest['feature_profile']=='sentinel_collector_v1'
    assert (out/'train.csv').exists() and (out/'validation.csv').exists() and (out/'test.csv').exists()
    assert 'attack_simulation' in (out/'features.csv').read_text()
    with pytest.raises(FileExistsError):publish_dataset(out,captures,seed=42)


def test_verifier_rejects_changed_raw_and_features_and_escaping_paths(tmp_path):
    from monitor.dataset.build import publish_dataset,verify_dataset
    out=tmp_path/'data'
    publish_dataset(out,[fake_recording()],seed=42)
    raw=next((out/'raw').glob('*.jsonl'))
    original=raw.read_bytes();raw.write_bytes(original+b'\n')
    with pytest.raises(ValueError,match='hash'):verify_dataset(out)
    raw.write_bytes(original)
    features=out/'features.csv';original_features=features.read_bytes()
    features.write_text(features.read_text().replace('7.9','0.0'))
    with pytest.raises(ValueError,match='hash'):verify_dataset(out)
    features.write_bytes(original_features)
    manifest=json.loads((out/'manifest.json').read_text())
    manifest['files']['../outside.txt']='0'*64
    (out/'manifest.json').write_text(json.dumps(manifest))
    with pytest.raises(ValueError,match='outside'):verify_dataset(out)


def test_unhealthy_capture_stays_auditable_but_is_excluded_from_training(tmp_path):
    from monitor.dataset.build import publish_dataset,verify_dataset
    meta,records=fake_recording()
    meta['quality']['health']['dropped_events']=1
    meta['quality'].update(training_eligible=False,reasons=['dropped_events'])
    out=tmp_path/'data';publish_dataset(out,[(meta,records)],seed=42)
    report=verify_dataset(out)
    assert report['rows']==5 and report['eligible_rows']==0
    assert sum(len((out/f'{p}.csv').read_text().splitlines())-1 for p in ('train','validation','test'))==0


def test_failed_export_does_not_publish_partial_dataset(tmp_path,monkeypatch):
    from monitor.dataset import build
    original=build.write_json
    def failing(path,value):
        if path.name=='manifest.json':raise OSError('disk failure')
        original(path,value)
    monkeypatch.setattr(build,'write_json',failing)
    with pytest.raises(OSError,match='disk failure'):
        build.publish_dataset(tmp_path/'out',[fake_recording()])
    assert not (tmp_path/'out').exists()


def test_missing_health_cannot_enter_dataset(tmp_path):
    from monitor.dataset.build import publish_dataset
    meta,records=fake_recording()
    del meta['quality']['health']['baseline_scan_errors']
    with pytest.raises(ValueError,match='health'):
        publish_dataset(tmp_path/'missing',[(meta,records)])


def test_duplicate_events_cannot_cross_captures(tmp_path):
    from monitor.dataset.build import publish_dataset
    meta,records=fake_recording()
    other,_=fake_recording('bulk_copy')
    with pytest.raises(ValueError,match='Duplicate event'):
        publish_dataset(tmp_path/'duplicate',[(meta,records),(other,records)])


def test_verifier_recomputes_eligibility_from_health(tmp_path):
    from monitor.dataset.build import digest,publish_dataset,verify_dataset
    out=tmp_path/'data';publish_dataset(out,[fake_recording()])
    path=next((out/'captures').glob('*.json'))
    meta=json.loads(path.read_text())
    meta['quality']['health']['dropped_events']=1
    path.write_text(json.dumps(meta))
    manifest=json.loads((out/'manifest.json').read_text())
    manifest['files'][path.relative_to(out).as_posix()]=digest(path)
    (out/'manifest.json').write_text(json.dumps(manifest))
    with pytest.raises(ValueError,match='quality'):
        verify_dataset(out)


@pytest.mark.parametrize('field',['label_counts','partitions_summary','quality'])
def test_verifier_recomputes_manifest_summaries(tmp_path,field):
    from monitor.dataset.build import publish_dataset,verify_dataset
    out=tmp_path/'data';publish_dataset(out,[fake_recording()])
    manifest=json.loads((out/'manifest.json').read_text())
    manifest[field]={}
    (out/'manifest.json').write_text(json.dumps(manifest))
    with pytest.raises(ValueError,match='Summary'):
        verify_dataset(out)


def test_verifier_requires_all_artifact_hashes(tmp_path):
    from monitor.dataset.build import publish_dataset,verify_dataset
    out=tmp_path/'data';publish_dataset(out,[fake_recording()])
    manifest=json.loads((out/'manifest.json').read_text())
    del manifest['files']['test.csv']
    (out/'manifest.json').write_text(json.dumps(manifest))
    with pytest.raises(ValueError,match='Unhashed'):
        verify_dataset(out)


@pytest.mark.parametrize('change',[{'scenario':'document_edits'}, {'source_kind':'controlled_benign'},
                                  {'operations':0},{'operations':True}])
def test_contradictory_workload_provenance_is_rejected(tmp_path,change):
    from monitor.dataset.build import publish_dataset
    meta,records=fake_recording();meta['workload'].update(change)
    with pytest.raises(ValueError,match='provenance'):
        publish_dataset(tmp_path/'data',[(meta,records)])


def test_short_recording_cannot_be_training_eligible(tmp_path):
    from monitor.dataset.build import publish_dataset
    meta,records=fake_recording()
    meta['finished_at']=(datetime.fromisoformat(meta['started_at'])+timedelta(seconds=5)).isoformat()
    with pytest.raises(ValueError,match='duration'):
        publish_dataset(tmp_path/'data',[(meta,records)])


def test_verifier_rejects_unlisted_source_recording(tmp_path):
    from monitor.dataset.build import publish_dataset,verify_dataset
    out=tmp_path/'data';publish_dataset(out,[fake_recording()])
    (out/'raw/stale.jsonl').write_bytes(next((out/'raw').glob('*.jsonl')).read_bytes())
    with pytest.raises(ValueError,match='inventory'):
        verify_dataset(out)


@pytest.fixture
def controlled_recorder(monkeypatch):
    from contextlib import nullcontext
    from types import SimpleNamespace
    from threading import Event as Flag
    from monitor.dataset import build
    clock={'t':0.,'utc_reads':0,'late':False,'failed':None}
    base=datetime(2026,12,7,tzinfo=timezone.utc)
    def utc_clock():
        value=base-timedelta(seconds=clock['utc_reads']*100)
        clock['utc_reads']+=1
        return value
    def sleep(seconds):
        assert seconds>=0,'negative sleep duration'
        clock['t']+=seconds
    monkeypatch.setattr(build.time,'monotonic',lambda:clock['t'])
    monkeypatch.setattr(build.time,'sleep',sleep)
    monkeypatch.setattr(build,'utcnow',utc_clock)
    monkeypatch.setattr(build.Fixture,'create',lambda parent,**kw:SimpleNamespace(root=parent,locked=nullcontext))
    class Live:
        alive=True
        def is_alive(self):return self.alive
    class FakeSpool:
        def __init__(self,*a):pass
        def increment(self,*a):pass
        def record_sample(self,*a):pass
        def stats(self):
            return dict(dropped_events=0,active_sampling_errors=0,baseline_scan_errors=0,baseline_status='ready')
    class FakeCollector:
        def __init__(self,root,emit,*a,**kw):
            self.emit=emit;clock['collector']=self
            self.observer=Live();self.observer.emitters={Live()};self.worker=Live()
            self.baseline_scan_complete=Flag();self.baseline_scan_complete.set()
            self.queue=SimpleNamespace(unfinished_tasks=0);self.pending_samples=[];self.dropped_events=0
        def start(self):pass
        def stop(self):
            clock['t']+=3
            if clock['late']:
                self.emit(Event(event_id=uuid4(),observed_at=base+timedelta(seconds=15),kind='modified',path='set-0/late.txt'))
            self.observer.alive=False;self.worker.alive=False
            for emitter in self.observer.emitters:emitter.alive=False
    def workload(fixture,scenario,**kw):
        clock['t']+=1
        collector=clock['collector']
        collector.emit(Event(event_id=uuid4(),observed_at=base+timedelta(seconds=2),kind='modified',path='set-0/owned.txt'))
        if clock['failed']=='observer':collector.observer.alive=False
        if clock['failed']=='emitter':next(iter(collector.observer.emitters)).alive=False
        if clock['failed']=='worker':collector.worker.alive=False
        return dict(scenario=scenario,source_kind='simulated_attack',operations=1,real_malware=False)
    monkeypatch.setattr(build,'Spool',FakeSpool);monkeypatch.setattr(build,'Collector',FakeCollector)
    monkeypatch.setattr(build,'run_workload',workload)
    return clock,base


def test_recording_uses_fixed_monotonic_interval_and_audits_shutdown_events(tmp_path,controlled_recorder):
    from monitor.dataset.build import record_capture
    clock,base=controlled_recorder;clock['late']=True
    meta,records=record_capture(tmp_path,'random_overwrite',seed=1,duration=12)
    assert meta['started_at']==base.isoformat()
    assert meta['finished_at']==(base+timedelta(seconds=12)).isoformat()
    assert len(records)==1 and records[0]['received_at']==(base+timedelta(seconds=2)).isoformat()
    assert len(meta['post_interval_events'])==1
    assert not meta['quality']['training_eligible']
    assert 'events_after_interval' in meta['quality']['reasons']


@pytest.mark.parametrize('component',['observer','emitter','worker'])
def test_stopped_collection_thread_cannot_produce_healthy_capture(tmp_path,controlled_recorder,component):
    from monitor.dataset.build import record_capture
    clock,_=controlled_recorder;clock['failed']=component
    meta,_=record_capture(tmp_path,'random_overwrite',seed=1,duration=12)
    assert not meta['quality']['training_eligible']
    assert any('alive_at_end' in reason for reason in meta['quality']['reasons'])


def test_real_collector_recording_has_warm_baseline_and_actual_entropy_change(tmp_path):
    from monitor.dataset.build import record_capture
    meta,records=record_capture(tmp_path,'random_overwrite',seed=51,count=8,duration=10)
    assert records
    assert meta['quality']['training_eligible'],meta['quality']
    assert meta['workload']['real_malware'] is False
    assert meta['quality']['health']['baseline_scan_errors']==0
    assert any(r['event']['entropy_delta'] is not None and r['event']['entropy_delta']>1 for r in records)
