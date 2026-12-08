import hashlib
import json
from pathlib import Path
import shutil
import pytest

DATA=Path(__file__).resolve().parents[1]/'datasets/office-smoke-v1'


def test_office_smoke_bundle_recomputes_windows_from_real_collector_events():
    from monitor.ml.office_check import load_office_smoke
    captures=load_office_smoke(DATA)
    assert {c['application']:len(c['records']) for c in captures}=={'word':36,'excel':28}
    assert all(c['windows'] and any(w['total']>0 for w in c['windows']) for c in captures)
    assert all(c['metadata']['training_admitted'] is False for c in captures)


@pytest.mark.parametrize('flaw',['raw_tamper','unverified_ui','dropped','pending','timeout','artifact_tamper'])
def test_unverified_or_corrupted_office_captures_are_not_evaluation_evidence(tmp_path,flaw):
    from monitor.ml.office_check import load_office_smoke
    target=tmp_path/'capture';shutil.copytree(DATA,target)
    if flaw=='raw_tamper':
        with (target/'word/events.jsonl').open('a') as f:f.write('{}\n')
    elif flaw=='artifact_tamper':(target/'word/artifacts/outputs/word-check.docx').write_bytes(b'corrupt')
    else:
        path=target/'word/capture.json';meta=json.loads(path.read_text())
        if flaw=='unverified_ui':meta['ui_operations_verified']=False
        elif flaw=='dropped':meta['health']['dropped_events']=1
        elif flaw=='pending':meta['health']['pending_samples']=1
        else:meta['timeout']=True
        path.write_text(json.dumps(meta))
        manifest=json.loads((target/'manifest.json').read_text())
        manifest['files']['word/capture.json']=hashlib.sha256(path.read_bytes()).hexdigest()
        (target/'manifest.json').write_text(json.dumps(manifest))
    with pytest.raises(ValueError):load_office_smoke(target)


@pytest.mark.parametrize('flaw',['profile','feature_order','model_tamper','threshold'])
def test_frozen_model_rejects_wrong_contract_or_corruption(tmp_path,flaw,ml_dependencies):
    from monitor.ml.office_check import load_frozen_model
    source=DATA.parents[1]/'models/sentinel-native-xgb-v2'
    for name in ('metadata.json','model.json'):shutil.copyfile(source/name,tmp_path/name)
    path=tmp_path/'metadata.json';meta=json.loads(path.read_text())
    if flaw=='profile':meta['feature_profile']='foreign_irp_profile'
    elif flaw=='feature_order':meta['feature_names'].reverse()
    elif flaw=='model_tamper':(tmp_path/'model.json').write_text('{}')
    else:meta['threshold']=float('nan')
    path.write_text(json.dumps(meta))
    with pytest.raises(ValueError):load_frozen_model(tmp_path)


def test_rule_replay_preserves_simultaneous_attack_like_events(tmp_path):
    from datetime import datetime,timezone
    from uuid import uuid4
    from monitor.contracts import Event
    from monitor.ml.office_check import _rule_replay
    stamp=datetime(2026,12,8,12,tzinfo=timezone.utc)
    records=[dict(received_at=stamp.isoformat(),event=Event(event_id=uuid4(),observed_at=stamp,
                    kind='deleted',path=f'docs/file-{i}.txt').model_dump(mode='json')) for i in range(35)]
    result=_rule_replay(records,tmp_path/'replay.db')
    assert result['closed_windows']>0
    assert result['alert_count']>0


def test_office_holdout_scores_saved_model_and_rules_without_admission(tmp_path,ml_dependencies):
    from monitor.ml.office_check import evaluate_office
    result=evaluate_office(DATA,DATA.parents[1]/'models/sentinel-native-xgb-v2',tmp_path)
    assert result['training_admitted'] is False and result['used_for_model_selection'] is False
    assert {r['application'] for r in result['applications']}=={'word','excel'}
    assert all(r['events']>0 and r['nonempty_windows']>0 and r['rule_replay']['closed_windows']>0
               for r in result['applications'])
    assert {r['application']:(r['flagged_windows'],r['flagged_nonempty_windows'],r['rule_replay']['alert_count'])
            for r in result['applications']}=={'word':(0,0,0),'excel':(0,0,0)}
    assert not list(tmp_path.glob('office-evaluation-*'))


@pytest.mark.parametrize('flaw',['initial_hash','initial_bytes','initial_content','program','program_hash',
                                  'unrelated_events','initial_save_missing','resave_missing'])
def test_office_requires_program_initial_save_and_resave_telemetry(tmp_path,flaw):
    from monitor.ml.office_check import load_office_smoke
    target=tmp_path/'evidence';shutil.copytree(DATA,target)
    path=target/'word/capture.json';meta=json.loads(path.read_text())
    raw=target/'word/events.jsonl';records=[json.loads(line) for line in raw.read_text().splitlines()]
    if flaw=='initial_hash':meta['operations']['initial'].pop('sha256')
    elif flaw=='initial_bytes':meta['operations']['initial'].pop('bytes')
    elif flaw=='initial_content':meta['operations']['initial'].pop('marker')
    elif flaw=='program':meta.pop('program')
    elif flaw=='program_hash':meta['program']['sha256']='not-a-hash'
    else:
        if flaw=='unrelated_events':
            records=records[:1];records[0]['event']['path']='unrelated/file.txt'
        else:
            size=meta['operations']['initial']['bytes'] if flaw=='initial_save_missing' else meta['files'][0]['bytes']
            records=[r for r in records if r['event'].get('size')!=size]
        raw.write_text(''.join(json.dumps(r)+'\n' for r in records))
        meta['events']=len(records);meta['raw_sha256']=hashlib.sha256(raw.read_bytes()).hexdigest()
    path.write_text(json.dumps(meta))
    manifest=json.loads((target/'manifest.json').read_text())
    for name in ('word/capture.json','word/events.jsonl'):
        manifest['files'][name]=hashlib.sha256((target/name).read_bytes()).hexdigest()
    (target/'manifest.json').write_text(json.dumps(manifest))
    with pytest.raises(ValueError):load_office_smoke(target)
