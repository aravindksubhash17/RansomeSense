"""Git false-alert regressions and independent attack-like behavior checks; no malware."""
from datetime import datetime,timedelta,timezone
from itertools import groupby
import json
from pathlib import Path
from uuid import uuid4

import pytest

from monitor.contracts import Event
from monitor.server.db import Store

BASE=datetime(2026,12,8,12,tzinfo=timezone.utc)
DATA=Path(__file__).resolve().parents[1]/'datasets/sentinel-apps-v3'


def capture_cases(scenarios):
    manifest=json.loads((DATA/'manifest.json').read_text(encoding='utf-8'))
    result=[]
    for entry in manifest['captures']:
        meta=json.loads((DATA/entry['metadata']).read_text(encoding='utf-8'))
        if meta['scenario'] in scenarios:result.append((meta['scenario'],entry['capture_id'],entry['raw']))
    return result


def recorded(name):
    return [(datetime.fromisoformat(r['received_at']),Event.model_validate(r['event']))
            for line in (DATA/name).read_text(encoding='utf-8').splitlines() if (r:=json.loads(line))]


def item(kind,path,offset=2,**kwargs):
    stamp=BASE+timedelta(seconds=offset)
    return stamp,Event(event_id=uuid4(),observed_at=stamp,kind=kind,path=path,**kwargs)


def pack_pair(root='repo/.git',hash_value='a'*40,offset=1):
    return [item('moved',f'{root}/objects/pack/.tmp-123-pack-{hash_value}.{ext}',offset+i*.1,
                 dest_path=f'{root}/objects/pack/pack-{hash_value}.{ext}',sample_status='ok',size=4096 if ext=='pack' else 2048,entropy=7.8 if ext=='pack' else 5.4)
            for i,ext in enumerate(('pack','idx'))]


def loose(index,root='repo/.git'):
    return f'{root}/objects/ab/{index:038x}'


def replay(tmp_path,records,other=None):
    store=Store(tmp_path/'monitor.db');store.provision_endpoint('fixture')
    if other:
        store.provision_endpoint('other')
        for stamp,events in groupby(sorted(other,key=lambda r:r[0]),key=lambda r:r[0]):
            store.ingest('other',[e for _,e in events],stamp)
    for stamp,events in groupby(sorted(records,key=lambda r:r[0]),key=lambda r:r[0]):
        store.ingest('fixture',[e for _,e in events],stamp)
    store.close_due_windows(max(r[0] for r in records)+timedelta(seconds=30))
    with store.connection() as db:
        alerts=[json.loads(r['payload']) for r in db.execute("SELECT payload FROM alerts WHERE endpoint_id='fixture' ORDER BY bucket")]
        windows=[json.loads(r['features']) for r in db.execute("SELECT features FROM windows WHERE endpoint_id='fixture' ORDER BY bucket")]
    return alerts,windows


@pytest.mark.parametrize('scenario,capture_id,raw',capture_cases({'git_checkout'}),ids=lambda v:str(v)[:40])
def test_recorded_git_checkout_repack_has_no_false_alerts(tmp_path,scenario,capture_id,raw):
    alerts,windows=replay(tmp_path,recorded(raw))
    assert windows
    assert alerts==[],[(a['score'],a['rules']) for a in alerts]
    assert any(w['deleted']>=20 for w in windows),'Raw telemetry must remain present'


@pytest.mark.parametrize('scenario,capture_id,raw',capture_cases({'random_overwrite','overwrite_rename','delete_recreate'}),ids=lambda v:str(v)[:40])
def test_previously_detected_native_attack_simulations_still_alert(tmp_path,scenario,capture_id,raw):
    alerts,_=replay(tmp_path,recorded(raw))
    assert alerts,scenario
    assert all(a['score']>=40 for a in alerts)


@pytest.mark.parametrize('kind',['deleted','moved'])
def test_repeated_notifications_for_one_path_are_not_a_mass_attack(tmp_path,kind):
    rows=[item('modified',f'docs/ordinary-{i}.txt',entropy=4,entropy_delta=0) for i in range(30)]
    rows += [item(kind,'docs/same.txt',2.1,dest_path='docs/same.tmp') if kind=='moved'
             else item(kind,'docs/same.txt',2.1) for _ in range(25)]
    assert replay(tmp_path,rows)[0]==[]


def test_completed_pack_pair_can_explain_old_object_cleanup(tmp_path):
    rows=pack_pair()+[item('deleted',loose(i)) for i in range(35)]
    assert replay(tmp_path,rows)[0]==[]


@pytest.mark.parametrize('delta',[None,0])
def test_git_cleanup_metadata_notifications_do_not_prove_content_changed(tmp_path,delta):
    rows=pack_pair()
    for i in range(35):
        rows.extend([item('modified',loose(i),1.5,entropy_delta=delta),item('deleted',loose(i))])
    assert replay(tmp_path,rows)[0]==[]


@pytest.mark.parametrize('delta',[-4,4])
def test_measured_object_content_change_then_deletion_is_not_cleanup(tmp_path,delta):
    rows=pack_pair()
    for i in range(35):
        rows.extend([item('modified',loose(i),1.5,entropy=7 if delta>0 else 0,entropy_delta=delta,sample_status='ok'),
                     item('deleted',loose(i))])
    assert replay(tmp_path,rows)[0]


def test_reused_metadata_locks_and_atomic_replacements_are_not_object_recreation(tmp_path):
    rows=pack_pair()+[item('deleted',f'repo/source-{i}.txt',2) for i in range(16)]
    rows += [item('modified',f'repo/other-{i}.txt',2) for i in range(10)]
    for name in ('index','HEAD'):
        rows.extend([item('deleted',f'repo/.git/{name}',2),
                     item('created',f'repo/.git/{name}',2.1),
                     item('moved',f'repo/.git/{name}.lock',2.1,dest_path=f'repo/.git/{name}',sample_status='ok',entropy=4)])
    for name in ('AUTO_MERGE.lock','packed-refs.lock'):
        rows.extend([item('deleted',f'repo/.git/{name}',2),item('created',f'repo/.git/{name}',2.1),item('deleted',f'repo/.git/{name}',2.2)])
    rows.extend([item('deleted','repo/.git/objects/info/packs',2),
                 item('created','repo/.git/objects/info/packs',2.1),
                 item('moved','repo/.git/objects/info/packs_abcdef',2.1,dest_path='repo/.git/objects/info/packs',sample_status='ok',entropy=4)])
    assert replay(tmp_path,rows)[0]==[]


@pytest.mark.parametrize('flaw',['missing_idx','different_hash','different_repository','unsampled','outside_window','replay','delayed','future','boundary','other_endpoint'])
def test_incomplete_or_ineligible_pack_context_cannot_hide_deletion(tmp_path,flaw):
    pair=pack_pair();other=None
    if flaw=='missing_idx':pair=pair[:1]
    if flaw=='different_hash':pair[1]=pack_pair(hash_value='b'*40)[1]
    if flaw=='different_repository':pair[1]=pack_pair(root='other/.git')[1]
    if flaw=='unsampled':pair=[(t,e.model_copy(update=dict(sample_status='missing',entropy=None))) for t,e in pair]
    if flaw=='replay':pair=[(t,e.model_copy(update=dict(source='replay'))) for t,e in pair]
    if flaw in {'delayed','future'}:
        pair=[(t,e.model_copy(update=dict(observed_at=t+timedelta(seconds=-31 if flaw=='delayed' else 31)))) for t,e in pair]
    if flaw=='boundary':pair=[(t,e.model_copy(update=dict(boundary_move=True))) for t,e in pair]
    if flaw=='other_endpoint':other=pair;pair=[]
    rows=pair+[item('deleted',loose(i),12 if flaw=='outside_window' else 2) for i in range(35)]
    assert replay(tmp_path,rows,other=other)[0]


def test_earlier_attack_evidence_is_not_erased_by_later_pack_receipts(tmp_path):
    rows=[item('deleted',loose(i),.5) for i in range(35)]+pack_pair()
    assert replay(tmp_path,rows)[0]


@pytest.mark.parametrize('boundary',[False,True])
@pytest.mark.parametrize('object_kind',['loose','packed'])
def test_mixed_created_and_moved_object_replacements_retain_deletion_evidence(tmp_path,boundary,object_kind):
    path=lambda i: loose(i) if object_kind=='loose' else f'repo/.git/objects/pack/pack-{i:040x}.pack'
    rows=pack_pair()+[item('deleted',path(i)) for i in range(35)]
    # Each operation stays below its separate threshold; together all 35 objects
    # were destructively replaced. A rename alert alone must not hide a failure.
    rows += [item('created',path(i),2.1,entropy=0,size=8,sample_status='ok') for i in range(17)]
    rows += [item('moved',None if boundary else f'incoming/replacement-{i}'+('.pack' if object_kind=='packed' else ''),2.1,
                  dest_path=path(i),boundary_move=boundary,entropy=0,size=8,sample_status='ok') for i in range(17,35)]
    alerts,_=replay(tmp_path,rows)
    assert alerts
    assert any(a['features']['rule_counts']['deleted']==35 for a in alerts)


def test_matched_pack_reinstallation_between_git_rounds_is_still_maintenance(tmp_path):
    rows=pack_pair()+[item('deleted',loose(i)) for i in range(35)]
    rows += [item('deleted',f'repo/source-{i}.txt') for i in range(18)]
    rows += [item('deleted',event.dest_path) for _,event in pack_pair()]
    rows += pack_pair(offset=2.1)
    assert replay(tmp_path,rows)[0]==[]


@pytest.mark.parametrize('before,after',[(8,0),(0,8)])
def test_same_entropy_size_changes_on_objects_are_not_cleanup(tmp_path,before,after):
    rows=pack_pair()
    for i in range(35):
        rows.extend([item('modified',loose(i),1.5,entropy=0,entropy_delta=0,size=before,sample_status='ok'),
                     item('modified',loose(i),1.6,entropy=0,entropy_delta=0,size=after,sample_status='ok'),
                     item('deleted',loose(i))])
    alerts,_=replay(tmp_path,rows)
    assert alerts
    assert any(a['features']['rule_counts']['deleted']==35 for a in alerts)


def test_equal_known_object_sizes_with_attribute_notifications_remain_cleanup(tmp_path):
    rows=pack_pair()
    for i in range(35):
        rows.extend([item('modified',loose(i),stamp,entropy=0,entropy_delta=0,size=8,sample_status='ok') for stamp in (1.5,1.6)])
        rows.append(item('deleted',loose(i)))
    assert replay(tmp_path,rows)[0]==[]


@pytest.mark.parametrize('suffix',['pack','idx'])
@pytest.mark.parametrize('size',[0,None])
def test_empty_or_unknown_size_pack_members_cannot_explain_deletion(tmp_path,suffix,size):
    pair=[(t,e.model_copy(update=dict(size=size,entropy=0))) if e.dest_path.endswith('.'+suffix) else (t,e) for t,e in pack_pair()]
    assert replay(tmp_path,pair+[item('deleted',loose(i)) for i in range(35)])[0]


@pytest.mark.parametrize('where',['working','git_unknown','git_object'])
@pytest.mark.parametrize('kind',['modified','moved','delete_recreate'])
def test_maintenance_does_not_hide_ransomware_like_mutations(tmp_path,where,kind):
    rows=pack_pair()
    for i in range(35):
        path=loose(i) if where=='git_object' else f'repo/.git/important-{i}.txt' if where=='git_unknown' else f'repo/documents/{i}.txt'
        if kind=='modified':rows.append(item('modified',path,entropy=7.9,entropy_delta=4,sample_status='ok'))
        elif kind=='moved':rows.append(item('moved',path,dest_path=path+'.locked'))
        else:rows.extend([item('deleted',path),item('created',path,2.1,entropy=7.9,sample_status='ok')])
    alerts,_=replay(tmp_path,rows)
    assert alerts,(where,kind)


@pytest.mark.parametrize('root',['repo/documents','repo/.git/refs/heads','repo/.git/unknown','other/.git/objects'])
def test_maintenance_does_not_hide_unrelated_destructive_deletions(tmp_path,root):
    rows=pack_pair()+[item('deleted',f'{root}/{i}.txt') for i in range(35)]
    assert replay(tmp_path,rows)[0]


def test_git_named_directory_alone_does_not_exempt_deletion(tmp_path):
    assert replay(tmp_path,[item('deleted',loose(i)) for i in range(35)])[0]


def test_recorded_git_with_simultaneous_encryption_still_alerts(tmp_path):
    _,_,raw=capture_cases({'git_checkout'})[0]
    rows=recorded(raw);stamp=rows[0][0]+timedelta(seconds=2)
    rows.extend((stamp,Event(event_id=uuid4(),observed_at=stamp,kind='modified',path=f'working/source-{i:02d}.txt',
                            sample_status='ok',entropy=7.9,entropy_delta=4)) for i in range(35))
    alerts,_=replay(tmp_path,rows)
    assert any(any(r['signal']=='modified_files' for r in a['rules']) for a in alerts)
