"""Publish a verified v2 corpus plus native real-application captures, without relabeling attacks."""
import argparse
from collections import Counter
import json
from pathlib import Path, PurePosixPath
import tempfile
from uuid import UUID

from monitor.contracts import Event, utcnow
from .applications import APPLICATIONS
from .application_capture import application_quality
from . import build
from .schema import PROFILE, aware, family_partitions, make_windows

# Fixed before collection; variants and overlapping windows stay with their family.
APPLICATION_FAMILY_PARTITIONS = {
    'archive_utility':'train', 'version_control':'validation', 'file_backup':'test',
    'chromium_browser':'train', 'word_processor':'test', 'spreadsheet':'validation',
}


def _hex(value, length):
    return isinstance(value,str) and len(value)==length and all(c in '0123456789abcdef' for c in value)


def _application_rows(meta, records):
    app = meta['scenario']
    outcome = meta['workload']
    if (app not in APPLICATIONS or meta.get('capture_kind')!='real_application'
            or meta['source_kind']!='real_application' or outcome.get('application')!=app
            or meta.get('recording_protocol')!='native_application_v3'
            or outcome.get('generated_files_only') is not True
            or meta.get('application_family')!=APPLICATIONS[app]['family']
            or outcome.get('family')!=meta['application_family']):
        raise ValueError('Application provenance does not match the native schema')
    if not _hex(meta['capture_id'],32):raise ValueError('Invalid capture ID')
    start,end = aware(meta['started_at']),aware(meta['finished_at'])
    if not 10 <= (end-start).total_seconds() <= 180:raise ValueError('Invalid application duration')
    if meta['quality']!=application_quality(meta['quality'].get('health'),records,outcome):
        raise ValueError('Application quality does not match recorded health/outcome')
    if not isinstance(meta.get('environment',{}).get('host_group'),str) or not meta['environment']['host_group']:
        raise ValueError('Missing host group')
    artifacts=meta.get('artifact_evidence')
    if not isinstance(artifacts,list):raise ValueError('Missing generated artifact evidence')
    paths=set()
    for artifact in artifacts:
        path=artifact.get('path')
        if (not isinstance(path,str) or '\\' in path or ':' in path or PurePosixPath(path).is_absolute()
                or '..' in PurePosixPath(path).parts or not path.startswith(('outputs/','working/'))
                or path in paths or type(artifact.get('bytes')) is not int or artifact['bytes']<0
                or not _hex(artifact.get('sha256'),64)):
            raise ValueError('Invalid generated artifact evidence')
        paths.add(path)
    if meta['quality']['training_eligible']:
        program=outcome.get('program',{})
        if (not artifacts or program.get('application')!=app or program.get('available') is not True
                or not _hex(program.get('sha256'),64) or not program.get('path') or not program.get('version')):
            raise ValueError('Eligible application capture lacks program/output evidence')
    late=meta['post_interval_events']
    if not isinstance(late,list) or meta['quality']['health']['events_after_interval']!=len(late):
        raise ValueError('Post-interval audit differs from health')
    for record in late:
        if set(record)!={'received_at','event'} or aware(record['received_at'])<end:
            raise ValueError('Invalid post-interval event audit')
        Event.model_validate(record['event'])
    rows=[]
    for row in make_windows(records,start=start,end=end,source_kind='controlled_benign'):
        row.update(source_kind='real_application',label_provenance='real_application_benign' if row['total'] else 'real_application_idle')
        rows.append(dict(capture_id=meta['capture_id'],scenario=app,split_group=meta['application_family'],seed=meta['seed'],
                         partition=APPLICATION_FAMILY_PARTITIONS[meta['application_family']],
                         training_eligible=meta['quality']['training_eligible'] and not row['excluded_events'],**row))
    return rows


def _rows(meta, records, partitions):
    if meta.get('capture_kind')=='real_application':return _application_rows(meta,records)
    if 'capture_kind' in meta:raise ValueError('Unsupported capture provenance')
    return build._rows(meta,records,partitions)


def _schema():
    schema=build._schema()
    schema.update(target='0 controlled benign, real application or idle; 1 observed attack simulation',
                  application_recording_protocol='native_application_v3',
                  real_application_provenance='installed application, controlled automation, generated files',
                  public_attack_admission='none; foreign sensor profiles require separate reviewed adapters and validation')
    return schema


def _summary(rows,captures):
    return dict(**build._summary(rows,captures),real_application_captures=sum(m.get('capture_kind')=='real_application' for m,_ in captures),
                raw_events=sum(len(r) for _,r in captures),
                source_captures=dict(Counter(m['source_kind'] for m,_ in captures)),
                recorded_seconds=sum((aware(m['finished_at'])-aware(m['started_at'])).total_seconds() for m,_ in captures))


def _card(manifest):
    return f'''# Native application expansion

{len(manifest['captures'])} recordings, {manifest['real_application_captures']} from real installed applications, {manifest['raw_events']} raw events,
{manifest['rows']} overlapping feature windows ({manifest['eligible_rows']} eligible), {manifest['recorded_seconds']/60:g} minutes.

This is a Windows laboratory dataset. Actual installed applications run controlled tasks on generated files.
Application launches, versions, executable hashes, command outcomes, generated output hashes and collector health are recorded.
It does not represent normal human use over a working day. Filesystem events have no process attribution;
application labels describe the controlled session. Zero genuine ransomware captures are included.

The original v2 controlled workloads and simulated attacks retain their original rows, labels and partitions.
New application families have fixed, separate partitions: archive/browser train, Git/spreadsheet validation,
backup/word-processing test. Only installed, successfully recorded applications contribute rows.
All captures currently come from one host; this is not machine-independent or future-time validation.
Repeated sessions and overlapping ten-second windows are correlated, not independent examples.

Use only the 15 feature names in schema.json as inputs. Metadata, labels, application names and split identifiers
must never be model features. Missing entropy stays null/empty. Failed applications, late events, sampling errors,
dropped events, incomplete baseline or stopped collector threads make captures ineligible. All attempts remain auditable.
features.csv contains all windows; train.csv, validation.csv and test.csv contain eligible windows only.
Labels distinguish real_application_benign, real_application_idle, controlled_benign, controlled_idle and attack_simulation.
Simulation labels do not establish real ransomware detection accuracy.

This dataset uses the native collector and canonical feature extractor. Local receipt times omit network delay.
Fixed half-second measurement checkpoints differ from the running server's rule-selected intervals.
The separate public-source audit contains foreign-sensor evidence; none is silently converted into native training rows.
No new model is trained or activated. The earlier IRP model uses a different feature profile.

Verify from the project directory:
`python -m monitor.dataset.expand verify --dataset datasets/sentinel-apps-v3`

The verifier checks all file hashes, original v2 source hashes, provenance/health gates, family splits,
duplicate event IDs, exact recomputed features and summaries. Hashes establish integrity relative to a manifest,
not independent authenticity if the entire manifest and evidence were maliciously rewritten.
'''


def publish_expansion(output, base_dataset, application_captures):
    base=Path(base_dataset).resolve()
    build.verify_dataset(base)
    base_manifest=json.loads((base/'manifest.json').read_text(encoding='utf-8'))
    captures=[]
    for entry in base_manifest['captures']:
        captures.append((json.loads((base/entry['metadata']).read_text(encoding='utf-8')),
                         [json.loads(line) for line in (base/entry['raw']).read_text(encoding='utf-8').splitlines()]))
    additions=list(application_captures)
    if not additions:raise ValueError('No application recordings supplied')
    if any(meta.get('capture_kind')!='real_application' for meta,_ in additions):raise ValueError('Only native application captures may be added')
    captures.extend(additions)
    output=Path(output).resolve()
    if output.exists():raise FileExistsError(output)
    output.parent.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=f'.{output.name}.building-',dir=output.parent) as temporary:
        stage=Path(temporary)/'dataset';stage.mkdir();(stage/'captures').mkdir();(stage/'raw').mkdir()
        partitions=family_partitions(base_manifest['seed']);rows=[];entries=[];ids=set();event_ids=set()
        for meta,records in captures:
            rows.extend(_rows(meta,records,partitions))
            build._check_event_ids([*records,*meta['post_interval_events']],event_ids)
            capture_id=meta['capture_id']
            if capture_id in ids:raise ValueError('Duplicate capture ID')
            ids.add(capture_id)
            entry=dict(capture_id=capture_id,metadata=f'captures/{capture_id}.json',raw=f'raw/{capture_id}.jsonl')
            entries.append(entry);build.write_json(stage/entry['metadata'],meta)
            (stage/entry['raw']).write_text(''.join(json.dumps(r,allow_nan=False)+'\n' for r in records),encoding='utf-8')
        for name,values in _exports(rows).items():(stage/name).write_text(build.csv_text(values),encoding='utf-8',newline='')
        (stage/'base_manifest.json').write_bytes((base/'manifest.json').read_bytes())
        build.write_json(stage/'schema.json',_schema())
        manifest=dict(schema_version=3,feature_profile=PROFILE,created_at=utcnow().isoformat(),seed=base_manifest['seed'],
                      base_manifest_sha256=build.digest(stage/'base_manifest.json'),real_ransomware_captures=0,
                      live_model_enabled=False,application_family_partitions=APPLICATION_FAMILY_PARTITIONS,
                      partitions=partitions,captures=entries,**_summary(rows,captures))
        (stage/'DATASET_CARD.md').write_text(_card(manifest),encoding='utf-8')
        manifest['files']={p.relative_to(stage).as_posix():build.digest(p) for p in sorted(stage.rglob('*')) if p.is_file()}
        build.write_json(stage/'manifest.json',manifest)
        verify_expansion(stage)
        if output.exists():raise FileExistsError(output)
        stage.rename(output)
    return manifest


def _exports(rows):
    return {'features.csv':rows,**{f'{p}.csv':[r for r in rows if r['partition']==p and r['training_eligible']]
                                 for p in ('train','validation','test')}}


def verify_expansion(directory):
    root=Path(directory).resolve()
    manifest=json.loads((root/'manifest.json').read_text(encoding='utf-8'))
    if (manifest.get('schema_version')!=3 or manifest.get('feature_profile')!=PROFILE
            or manifest.get('real_ransomware_captures')!=0 or manifest.get('live_model_enabled') is not False):
        raise ValueError('Unsupported expanded dataset provenance/profile')
    def checked(name):
        path=(root/name).resolve()
        if not path.is_relative_to(root):raise ValueError('Artifact is outside dataset directory')
        return path
    required={'features.csv','train.csv','validation.csv','test.csv','schema.json','DATASET_CARD.md','base_manifest.json'}
    if not required<=manifest['files'].keys():raise ValueError('Unhashed dataset artifact')
    for name,expected in manifest['files'].items():
        if build.digest(checked(name))!=expected:raise ValueError(f'Artifact hash mismatch: {name}')
    actual={p.relative_to(root).as_posix() for p in root.rglob('*') if p.is_file()}
    if actual!=set(manifest['files'])|{'manifest.json'}:raise ValueError('Artifact inventory differs')
    if json.loads(checked('schema.json').read_text(encoding='utf-8'))!=_schema():raise ValueError('Feature schema/extractor changed')
    partitions=family_partitions(manifest['seed'])
    if manifest['partitions']!=partitions or manifest['application_family_partitions']!=APPLICATION_FAMILY_PARTITIONS:
        raise ValueError('Family partition mapping changed')
    base=json.loads(checked('base_manifest.json').read_text(encoding='utf-8'))
    if (build.digest(checked('base_manifest.json'))!=manifest['base_manifest_sha256']
            or base.get('schema_version')!=2 or base.get('feature_profile')!=PROFILE
            or base.get('seed')!=manifest['seed'] or base.get('real_ransomware_captures')!=0):
        raise ValueError('Invalid base provenance')
    base_entries=base['captures']
    if manifest['captures'][:len(base_entries)]!=base_entries:raise ValueError('Original capture order/inventory changed')
    for entry in base_entries:
        for key in ('metadata','raw'):
            if build.digest(checked(entry[key]))!=base['files'].get(entry[key]):raise ValueError('Original source recording changed')
    rows=[];captures=[];ids=set();event_ids=set()
    for index,entry in enumerate(manifest['captures']):
        if entry['capture_id'] in ids:raise ValueError('Duplicate capture ID')
        ids.add(entry['capture_id'])
        if entry['metadata'] not in manifest['files'] or entry['raw'] not in manifest['files']:raise ValueError('Unhashed source recording')
        meta=json.loads(checked(entry['metadata']).read_text(encoding='utf-8'))
        records=[json.loads(line) for line in checked(entry['raw']).read_text(encoding='utf-8').splitlines()]
        if meta['capture_id']!=entry['capture_id']:raise ValueError('Capture ID mismatch')
        if (index>=len(base_entries))!=(meta.get('capture_kind')=='real_application'):
            raise ValueError('Application/base provenance boundary changed')
        rows.extend(_rows(meta,records,partitions));build._check_event_ids([*records,*meta['post_interval_events']],event_ids)
        captures.append((meta,records))
    if len(captures)<=len(base_entries):raise ValueError('No application recordings supplied')
    for name,values in _exports(rows).items():
        if checked(name).read_text(encoding='utf-8')!=build.csv_text(values):raise ValueError(f'Recomputed features/split differ: {name}')
    summary=_summary(rows,captures)
    if any(manifest.get(k)!=v for k,v in summary.items()):raise ValueError('Recomputed summary differs')
    return dict(verified=True,recordings=len(captures),rows=len(rows),eligible_rows=summary['eligible_rows'],
                real_application_captures=summary['real_application_captures'],real_ransomware_captures=0,
                raw_events=summary['raw_events'],recorded_seconds=summary['recorded_seconds'])


def main():
    parser=argparse.ArgumentParser(description=__doc__);sub=parser.add_subparsers(dest='command',required=True)
    publish=sub.add_parser('publish');publish.add_argument('--base',type=Path,required=True)
    publish.add_argument('--captures',type=Path,required=True);publish.add_argument('--output',type=Path,required=True)
    verify=sub.add_parser('verify');verify.add_argument('--dataset',type=Path,required=True)
    args=parser.parse_args()
    if args.command=='verify':report=verify_expansion(args.dataset)
    else:
        captures=load_application_captures(args.captures)
        publish_expansion(args.output,args.base,captures);report=verify_expansion(args.output)
    print(json.dumps(report,indent=2))


def load_application_captures(directory):
    captures=[]
    for session in sorted(Path(directory).glob('app-session-*')):
        evidence=session/'evidence';attempt=evidence/'attempt.json'
        if not attempt.is_file():raise ValueError(f'incomplete session has no attempt audit: {session.name}')
        audit=json.loads(attempt.read_text(encoding='utf-8'))
        if audit.get('status')!='complete' or not (evidence/'capture.json').is_file() or not (evidence/'events.jsonl').is_file():
            raise ValueError(f'incomplete session cannot be silently omitted: {session.name}')
        meta=json.loads((evidence/'capture.json').read_text(encoding='utf-8'))
        if meta['capture_id']!=audit.get('capture_id'):raise ValueError('Attempt/capture identity differs')
        records=[json.loads(line) for line in (evidence/'events.jsonl').read_text(encoding='utf-8').splitlines()]
        captures.append((meta,records))
    return captures


if __name__=='__main__':main()
