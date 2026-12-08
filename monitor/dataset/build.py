"""Record safe local workloads and export an explicitly controlled dataset."""
import argparse
from collections import Counter
import csv
from datetime import timedelta
import hashlib
import io
import json
from pathlib import Path
import platform
import tempfile
from threading import Lock
import time
from uuid import UUID, uuid4

from monitor.agent.collector import Collector
from monitor.agent.spool import Spool
from monitor.contracts import Event, utcnow
from .schema import PROFILE, FEATURE_NAMES, SCENARIOS, STRIDE_SECONDS, WINDOW_SECONDS, aware, family_partitions, make_windows
from .workloads import Fixture, run_workload

COLUMNS=('capture_id','scenario','split_group','seed','partition','training_eligible',
         'window_start','window_end','target_behavior','label_provenance','source_kind','excluded_events',*FEATURE_NAMES)


def digest(path):
    with Path(path).open('rb') as stream:
        return hashlib.file_digest(stream,'sha256').hexdigest()


def write_json(path,value):
    path.write_text(json.dumps(value,indent=2,allow_nan=False)+'\n',encoding='utf-8')


def csv_text(rows):
    stream=io.StringIO(newline='')
    writer=csv.DictWriter(stream,fieldnames=COLUMNS,lineterminator='\n')
    writer.writeheader();writer.writerows(rows)
    return stream.getvalue()


def collection_quality(health,records):
    counts=('dropped_events','active_sampling_errors','baseline_scan_errors','collector_queue_at_stop',
            'pending_samples_at_stop','collector_dropped_events','events_after_interval')
    flags=('workload_overran','shutdown_incomplete')
    live=('observer_alive_at_end','emitters_alive_at_end','worker_alive_at_end')
    if (not isinstance(health,dict)
            or any(type(health.get(k)) is not int or health[k]<0 for k in counts)
            or any(type(health.get(k)) is not bool for k in (*flags,*live))
            or not isinstance(health.get('baseline_status'),str)):
        raise ValueError('Missing or invalid collection health')
    reasons=[k for k in (*counts,*flags) if health[k]]
    reasons.extend(k for k in live if not health[k])
    if health['baseline_status']!='ready':reasons.append('baseline_not_ready')
    if not records:reasons.append('no_recorded_mutations')
    return dict(training_eligible=not reasons,reasons=reasons,health=health)


def _check_event_ids(records,seen):
    for record in records:
        event_id=UUID(str(record['event']['event_id']))
        if event_id in seen:raise ValueError('Duplicate event ID across recordings')
        seen.add(event_id)


def _summary(rows,captures):
    return dict(rows=len(rows),eligible_rows=sum(r['training_eligible'] for r in rows),
                label_counts=dict(Counter(r['label_provenance'] for r in rows)),
                partitions_summary={p:dict(rows=sum(r['partition']==p and r['training_eligible'] for r in rows),
                                          groups=sorted({r['scenario'] for r in rows if r['partition']==p}),
                                          labels=sorted({r['target_behavior'] for r in rows if r['partition']==p and r['training_eligible']}))
                                    for p in ('train','validation','test')},
                quality=[dict(capture_id=m['capture_id'],scenario=m['scenario'],**m['quality']) for m,_ in captures])


def record_capture(workdir,scenario,*,seed,count=48,duration=12):
    if scenario not in SCENARIOS or type(duration) is not int or not 10<=duration<=60:
        raise ValueError('Use a declared scenario and recording duration between 10 and 60 seconds')
    workdir=Path(workdir).resolve();workdir.mkdir(parents=True,exist_ok=True)
    session=Path(tempfile.mkdtemp(prefix='recording-',dir=workdir)).resolve()
    if session.parent!=workdir:
        raise ValueError('Recording workspace escaped its parent')
    fixture=Fixture.create(session,seed=seed,count=count)
    spool=Spool(session/'baseline.db')
    records=[];post_interval=[];mutex=Lock();state={'started':None,'closed':False,'warmup_events':0}
    def emit(event):
        with mutex:
            if state['started'] is None:
                state['warmup_events']+=1
            else:
                received=state['started']+timedelta(seconds=time.monotonic()-state['begin'])
                record=dict(received_at=received.isoformat(),event=event.model_dump(mode='json'))
                if not state['closed'] and received<=state['finished']:
                    records.append(record)
                else:
                    post_interval.append(record)
    collector=Collector(fixture.root,emit,spool.increment,sample_report=spool.record_sample,baseline_store=spool)
    with fixture.locked():
        collector.start()
        try:
            deadline=time.monotonic()+30
            while not (collector.baseline_scan_complete.is_set() and spool.stats()['baseline_status']=='ready'
                       and not collector.queue.unfinished_tasks and not collector.pending_samples):
                if time.monotonic()>deadline:
                    raise RuntimeError('Baseline warmup did not become ready')
                time.sleep(.02)
            time.sleep(.2)
            with mutex:
                started=utcnow();begin=time.monotonic();finished=started+timedelta(seconds=duration)
                state.update(started=started,begin=begin,finished=finished)
            time.sleep(1)
            workload=run_workload(fixture,scenario,seed=seed)
            overran=time.monotonic()-begin>duration
            while True:
                remaining=duration-(time.monotonic()-begin)
                if remaining<=0:break
                time.sleep(min(.1,remaining))
            with mutex:
                state['closed']=True
            queue_at_stop=collector.queue.unfinished_tasks
            pending_at_stop=len(collector.pending_samples)
            emitters=tuple(collector.observer.emitters)
            live=dict(observer_alive_at_end=collector.observer.is_alive(),
                      emitters_alive_at_end=bool(emitters) and all(e.is_alive() for e in emitters),
                      worker_alive_at_end=collector.worker.is_alive())
        finally:
            with mutex:
                state['closed']=True
            collector.stop()
    health=spool.stats()
    health.update(collector_queue_at_stop=queue_at_stop,pending_samples_at_stop=pending_at_stop,
                  collector_dropped_events=collector.dropped_events,workload_overran=overran,
                  events_after_interval=len(post_interval),**live,
                  shutdown_incomplete=(collector.observer.is_alive() or collector.worker.is_alive()
                                       or any(e.is_alive() for e in emitters)))
    meta=dict(capture_id=uuid4().hex,scenario=scenario,source_kind=SCENARIOS[scenario],seed=seed,
              started_at=started.isoformat(),finished_at=finished.isoformat(),fixture_count=count,
              workload=workload,warmup_events_discarded=state['warmup_events'],
              post_interval_events=post_interval,
              quality=collection_quality(health,records))
    write_json(session/'capture.json',meta)
    (session/'events.jsonl').write_text(''.join(json.dumps(r,allow_nan=False)+'\n' for r in records),encoding='utf-8')
    return meta,records


def _rows(meta,records,partitions):
    scenario=meta['scenario']
    workload=meta['workload']
    if (scenario not in SCENARIOS or meta['source_kind']!=SCENARIOS[scenario]
            or workload.get('real_malware') is not False or workload.get('scenario')!=scenario
            or workload.get('source_kind')!=meta['source_kind']
            or type(workload.get('operations')) is not int or workload['operations']<=0
            or type(meta['quality']['training_eligible']) is not bool):
        raise ValueError('Capture provenance does not match the controlled schema')
    started,finished=aware(meta['started_at']),aware(meta['finished_at'])
    if not 10<=(finished-started).total_seconds()<=60:
        raise ValueError('Recording duration must be between 10 and 60 seconds')
    if meta['quality']!=collection_quality(meta['quality'].get('health'),records):
        raise ValueError('Capture quality does not match collection health')
    post_interval=meta['post_interval_events']
    if not isinstance(post_interval,list) or meta['quality']['health']['events_after_interval']!=len(post_interval):
        raise ValueError('Post-interval event audit differs from collection health')
    for record in post_interval:
        if set(record)!={'received_at','event'} or aware(record['received_at'])<finished:
            raise ValueError('Invalid post-interval event audit')
        Event.model_validate(record['event'])
    capture_id=meta['capture_id']
    if not isinstance(capture_id,str) or len(capture_id)!=32 or any(c not in '0123456789abcdef' for c in capture_id):
        raise ValueError('Invalid capture ID')
    result=[]
    for row in make_windows(records,start=meta['started_at'],end=meta['finished_at'],source_kind=meta['source_kind']):
        result.append(dict(capture_id=capture_id,scenario=scenario,split_group=scenario,seed=meta['seed'],
                           partition=partitions[scenario],training_eligible=meta['quality']['training_eligible'] and not row['excluded_events'],**row))
    return result


def _schema():
    return dict(feature_profile=PROFILE,feature_names=list(FEATURE_NAMES),window_seconds=WINDOW_SECONDS,
                stride_seconds=STRIDE_SECONDS,interval='receipt time [end-10,end], inclusive endpoints',
                missing_values='JSON null; empty CSV field; never invented zero',
                target='0 controlled benign/idle; 1 simulated attack-like workload with observed events',
                real_ransomware_ground_truth=False,
                recording_protocol='fixed_monotonic_interval_v2',
                feature_extractor_sha256=digest(Path(__file__).resolve().parents[1]/'server/features.py'))


def _dataset_card(manifest):
    return f'''# Sentinel collector dataset

This is a **controlled starter dataset**, recorded through Sentinel's actual Windows collector. It contains real filesystem notifications from generated files, with baseline entropy sampling and recovery. It contains **zero real ransomware captures**. Positive targets describe attack-like simulations; they are not real malware ground truth.

- Recordings: {len(manifest['captures'])}; feature windows: {manifest['rows']}; eligible windows: {manifest['eligible_rows']}.
- Feature profile: `{PROFILE}`; 15 scalar inputs from the canonical server extractor and its per-file entropy-increase list.
- Source labels: controlled benign workloads, simulated attack-like workloads, and controlled idle windows.
- Related variants of each scenario family stay in one partition. Windows overlap and are not independent samples.
- Measurement intervals have exact monotonic-clock boundaries anchored to UTC. Observer, emitter and sampler-worker liveness are checked before shutdown. Late callbacks remain in the capture audit and make that capture ineligible for training.
- CSV files: `features.csv` includes all windows; `train.csv`, `validation.csv`, `test.csv` include only eligible windows. Read only the columns listed in `schema.json` as model inputs. Metadata and labels must never become features.
- JSONL in `raw/` stores metadata-only Event records and local receipt times. `captures/` stores scenario, seed and collection health. No user file contents were recorded.

## What this improves

The measurements use the same collector and feature calculations as the project, including missing entropy values. Benign bulk operations and high-entropy cache/backup writes are included to challenge simple burst/entropy heuristics. Partial-overwrite simulations retain the collector's actual prefix-sampling blind spot instead of inventing an entropy signal.

## Limits

All recordings are controlled workloads on one Windows host and generated files; they are not representative recordings of Firefox, Office, backups or other real applications. Local receipt times omit network batching/delay, and sampling windows are fixed measurement checkpoints rather than the server's rule-selected best interval. Scenario labels do not prove causally attributable malware behavior. The dataset is suitable for pipeline development and controlled experiments, not a deployment accuracy claim. Synthetic positives must remain separately identified when adding independently reviewed real attack captures.

The existing public IRP model expects a different feature schema and must not be used with these CSVs. No new model is trained or enabled by this builder. Before production training, collect independently labeled real application activity and vetted attack traces with this same sensor, use independent machines/time periods/families, and validate false alarms on realistic workloads.

## Rebuild and verify

From the project directory:

```powershell
.\\.venv\\Scripts\\python.exe -m monitor.dataset.build build --output datasets/sentinel-local-next --workdir runtime/dataset-work --repeats 3
.\\.venv\\Scripts\\python.exe -m monitor.dataset.build verify --dataset DATASET_DIRECTORY
```

Use this dataset directory in place of `DATASET_DIRECTORY`. The verifier checks the complete artifact inventory and hashes, recomputes every feature row from raw events, derives eligibility from recorded health, and checks split exports. Hashes detect modification relative to the manifest, not authenticity against a maliciously rewritten manifest. Generated fixture folders are retained under the chosen work directory for inspection. The running monitoring dashboard receives none of these training events.
'''


def publish_dataset(output,captures,*,seed=20261207):
    captures=list(captures)
    output=Path(output).resolve()
    if output.exists():raise FileExistsError(output)
    output.parent.mkdir(parents=True,exist_ok=True)
    partitions=family_partitions(seed)
    with tempfile.TemporaryDirectory(prefix=f'.{output.name}.building-',dir=output.parent) as temporary:
        owned=Path(temporary).resolve()
        if owned.parent!=output.parent:raise ValueError('Staging escaped output parent')
        stage=owned/'dataset';stage.mkdir();(stage/'raw').mkdir();(stage/'captures').mkdir()
        all_rows=[];capture_entries=[];seen=set();event_ids=set()
        for meta,records in captures:
            rows=_rows(meta,records,partitions)
            _check_event_ids([*records,*meta['post_interval_events']],event_ids)
            capture_id=meta['capture_id']
            if capture_id in seen:raise ValueError('Duplicate capture ID')
            seen.add(capture_id)
            meta_name=f'captures/{capture_id}.json';raw_name=f'raw/{capture_id}.jsonl'
            write_json(stage/meta_name,meta)
            (stage/raw_name).write_text(''.join(json.dumps(r,allow_nan=False)+'\n' for r in records),encoding='utf-8')
            capture_entries.append(dict(capture_id=capture_id,metadata=meta_name,raw=raw_name))
            all_rows.extend(rows)
        if not capture_entries:raise ValueError('No recordings supplied')
        (stage/'features.csv').write_text(csv_text(all_rows),encoding='utf-8',newline='')
        for partition in ('train','validation','test'):
            (stage/f'{partition}.csv').write_text(csv_text([r for r in all_rows if r['partition']==partition and r['training_eligible']]),encoding='utf-8',newline='')
        write_json(stage/'schema.json',_schema())
        manifest=dict(schema_version=2,feature_profile=PROFILE,created_at=utcnow().isoformat(),seed=seed,
                      real_ransomware_captures=0,live_model_enabled=False,python=platform.python_version(),
                      partitions=partitions,captures=capture_entries,**_summary(all_rows,captures))
        (stage/'DATASET_CARD.md').write_text(_dataset_card(manifest),encoding='utf-8')
        manifest['files']={p.relative_to(stage).as_posix():digest(p) for p in sorted(stage.rglob('*')) if p.is_file()}
        write_json(stage/'manifest.json',manifest)
        verify_dataset(stage)
        if output.exists():raise FileExistsError(output)
        stage.rename(output)
    return manifest


def verify_dataset(directory):
    root=Path(directory).resolve()
    manifest=json.loads((root/'manifest.json').read_text(encoding='utf-8'))
    if (manifest.get('schema_version')!=2 or manifest.get('feature_profile')!=PROFILE
            or manifest.get('real_ransomware_captures')!=0 or manifest.get('live_model_enabled') is not False):
        raise ValueError('Unsupported dataset provenance/profile')
    def checked(name):
        path=(root/name).resolve()
        if not path.is_relative_to(root):raise ValueError('Artifact is outside dataset directory')
        return path
    for name,expected in manifest['files'].items():
        if digest(checked(name))!=expected:raise ValueError(f'Artifact hash mismatch: {name}')
    required={'features.csv','train.csv','validation.csv','test.csv','schema.json','DATASET_CARD.md'}
    if not required<=manifest['files'].keys():raise ValueError('Unhashed dataset artifact')
    actual={p.relative_to(root).as_posix() for p in root.rglob('*') if p.is_file()}
    if actual!=set(manifest['files'])|{'manifest.json'}:raise ValueError('Artifact inventory differs from manifest')
    if json.loads(checked('schema.json').read_text(encoding='utf-8'))!=_schema():
        raise ValueError('Feature schema/extractor changed')
    partitions=family_partitions(manifest['seed'])
    if manifest['partitions']!=partitions:raise ValueError('Partition mapping changed')
    rows=[];ids=set();event_ids=set();captures=[]
    for entry in manifest['captures']:
        if entry['capture_id'] in ids:raise ValueError('Duplicate capture ID')
        ids.add(entry['capture_id'])
        if entry['metadata'] not in manifest['files'] or entry['raw'] not in manifest['files']:
            raise ValueError('Unhashed source recording')
        meta=json.loads(checked(entry['metadata']).read_text(encoding='utf-8'))
        if meta['capture_id']!=entry['capture_id']:raise ValueError('Capture ID mismatch')
        records=[json.loads(line) for line in checked(entry['raw']).read_text(encoding='utf-8').splitlines()]
        rows.extend(_rows(meta,records,partitions))
        _check_event_ids([*records,*meta['post_interval_events']],event_ids)
        captures.append((meta,records))
    if not captures:raise ValueError('No recordings supplied')
    expected={'features.csv':rows,**{f'{p}.csv':[r for r in rows if r['partition']==p and r['training_eligible']] for p in ('train','validation','test')}}
    for name,values in expected.items():
        if checked(name).read_text(encoding='utf-8')!=csv_text(values):raise ValueError(f'Recomputed features/split differ: {name}')
    summary=_summary(rows,captures)
    if any(manifest.get(k)!=v for k,v in summary.items()):raise ValueError('Summary counts differ')
    eligible=summary['eligible_rows']
    return dict(verified=True,recordings=len(ids),rows=len(rows),eligible_rows=eligible,real_ransomware_captures=0)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    commands=parser.add_subparsers(dest='command',required=True)
    build=commands.add_parser('build');build.add_argument('--output',type=Path,required=True)
    build.add_argument('--workdir',type=Path,default=Path('runtime/dataset-work'))
    build.add_argument('--repeats',type=int,default=3);build.add_argument('--seed',type=int,default=20261207)
    verify=commands.add_parser('verify');verify.add_argument('--dataset',type=Path,required=True)
    args=parser.parse_args()
    if args.command=='verify':
        print(json.dumps(verify_dataset(args.dataset),indent=2));return
    if args.output.exists():raise FileExistsError(args.output)
    if not 1<=args.repeats<=20:raise ValueError('Repeats must be between 1 and 20')
    captures=[]
    for index,scenario in enumerate(SCENARIOS):
        for repeat in range(args.repeats):
            seed=args.seed+index*100+repeat
            meta,records=record_capture(args.workdir,scenario,seed=seed,count=[32,48,60][repeat%3])
            captures.append((meta,records))
            print(json.dumps(dict(completed=len(captures),total=len(SCENARIOS)*args.repeats,scenario=scenario,
                                  events=len(records),eligible=meta['quality']['training_eligible'],reasons=meta['quality']['reasons'])),flush=True)
    report=publish_dataset(args.output,captures,seed=args.seed)
    print(json.dumps(dict(output=str(args.output),recordings=len(captures),rows=report['rows'],eligible_rows=report['eligible_rows']),indent=2),flush=True)


if __name__=='__main__':main()
