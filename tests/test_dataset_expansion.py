import csv
import json
from uuid import uuid4
import pytest

from test_dataset_build import fake_recording
from monitor.dataset.build import digest, publish_dataset


def app_recording(application='seven_zip'):
    from monitor.dataset.applications import APPLICATIONS
    from monitor.dataset.application_capture import application_quality
    meta, records = fake_recording('bulk_copy')
    family = APPLICATIONS[application]['family']
    meta.update(capture_kind='real_application', source_kind='real_application', scenario=application,recording_protocol='native_application_v3',
                application_family=family, environment=dict(host_group='test-host'),
                artifact_evidence=[dict(path='outputs/generated.zip',bytes=123,sha256='a'*64)])
    count=1 if application=='robocopy' else 2
    meta['quality']['health']['observer_queue_at_stop']=0
    meta['workload'] = dict(application=application, family=family, success=True, actions=count,
                            rounds_requested=1,rounds_completed=1,round_evidence=[dict(index=0,verified=True,
                            files=[dict(path=f'outputs/generated-{i}.txt',sha256='a'*64) for i in range(16)])],
                            generated_files_only=True, commands=[dict(returncode=1 if application=='robocopy' else 0,timed_out=False) for _ in range(count)],
                            program=dict(application=application, available=True, path='C:/test/app.exe',
                                         version='1',sha256='b'*64))
    # A legitimate missing sample must remain null, not turn into zero.
    records[0]['event'].update(entropy=None,entropy_delta=None,sample_status='unavailable')
    meta['quality'] = application_quality(meta['quality']['health'],records,meta['workload'])
    return meta,records


def base_dataset(path):
    publish_dataset(path,[fake_recording('random_overwrite'),fake_recording('bulk_copy')])
    return path


def test_expansion_preserves_base_features_and_groups_app_families(tmp_path):
    from monitor.dataset.expand import publish_expansion,verify_expansion
    base=base_dataset(tmp_path/'base'); original=(base/'features.csv').read_text()
    captures=[app_recording(a) for a in ('seven_zip','seven_zip','git_checkout','robocopy')]
    out=tmp_path/'expanded';publish_expansion(out,base,captures)
    report=verify_expansion(out)
    assert report['verified'] and report['real_application_captures']==4 and report['real_ransomware_captures']==0
    assert (base/'features.csv').read_text()==original
    assert (out/'features.csv').read_text().startswith(original)
    rows=list(csv.DictReader((out/'features.csv').open()))
    apps=[r for r in rows if r['source_kind']=='real_application']
    assert apps and all(r['target_behavior']=='0' for r in apps)
    assert all(r['entropy_mean']=='' for r in apps)
    assert len({r['partition'] for r in apps})==3
    for family in {r['split_group'] for r in apps}:
        assert len({r['partition'] for r in apps if r['split_group']==family})==1


def test_failed_application_remains_auditable_and_is_excluded(tmp_path):
    from monitor.dataset.expand import publish_expansion,verify_expansion
    from monitor.dataset.application_capture import application_quality
    meta,records=app_recording();meta['workload']['success']=False
    meta['quality']=application_quality(meta['quality']['health'],records,meta['workload'])
    out=tmp_path/'expanded';publish_expansion(out,base_dataset(tmp_path/'base'),[(meta,records)])
    assert verify_expansion(out)['eligible_rows']==10
    assert meta['capture_id'] in (out/'features.csv').read_text()
    assert meta['capture_id'] not in (out/'train.csv').read_text()


@pytest.mark.parametrize('fault',['quality','source','family','duplicate','public'])
def test_invalid_provenance_never_publishes_partial_expansion(tmp_path,fault):
    from monitor.dataset.expand import publish_expansion
    meta,records=app_recording();captures=[(meta,records)]
    if fault=='quality':meta['quality']['health']['dropped_events']=1
    if fault=='source':meta['source_kind']='controlled_benign'
    if fault=='family':meta['application_family']='made-up'
    if fault=='duplicate':captures.append((dict(meta,capture_id=uuid4().hex),records))
    if fault=='public':meta['capture_kind']=meta['source_kind']='public_attack'
    with pytest.raises(ValueError):publish_expansion(tmp_path/'out',base_dataset(tmp_path/'base'),captures)
    assert not (tmp_path/'out').exists()


@pytest.mark.parametrize('fault',['features','partition','health','extra_file'])
def test_verifier_recomputes_rows_and_admission_even_after_rehash(tmp_path,fault):
    from monitor.dataset.expand import publish_expansion,verify_expansion
    out=tmp_path/'out';publish_expansion(out,base_dataset(tmp_path/'base'),[app_recording()])
    manifest=json.loads((out/'manifest.json').read_text())
    if fault=='partition':manifest['application_family_partitions']['archive_utility']='test'
    elif fault=='extra_file':(out/'raw/extra.jsonl').write_text('{}')
    else:
        if fault=='features':
            path=out/'features.csv';path.write_text(path.read_text().replace('real_application_benign','attack_simulation'))
        else:
            entry=manifest['captures'][-1];path=out/entry['metadata']
            meta=json.loads(path.read_text());meta['quality']['health']['dropped_events']=1
            path.write_text(json.dumps(meta))
        manifest['files'][path.relative_to(out).as_posix()]=digest(path)
    (out/'manifest.json').write_text(json.dumps(manifest))
    with pytest.raises(ValueError):verify_expansion(out)


def test_expansion_requires_verified_original_dataset(tmp_path):
    from monitor.dataset.expand import publish_expansion
    base=base_dataset(tmp_path/'base');(base/'test.csv').write_text('tampered')
    with pytest.raises(ValueError,match='hash'):publish_expansion(tmp_path/'out',base,[app_recording()])
    assert not (tmp_path/'out').exists()
