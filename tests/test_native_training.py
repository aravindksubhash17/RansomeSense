from dataclasses import replace
import json
import math
from pathlib import Path
import pytest


def examples():
    from monitor.ml.native import NativeSample
    rows=[]
    for split in ('train','validation','test'):
        for label in (0,1):
            for capture in range(3):
                for window in range(4):
                    values=[1.+window if not label else 100.+window]*15
                    values[11]=None;values[12]=None
                    rows.append(NativeSample(f'{split}-{label}-{capture}',f'{split}-family-{label}',split,label,tuple(values)))
    return rows


def test_native_loader_keeps_null_entropy_and_excludes_metadata():
    from monitor.ml.native import load_native
    from monitor.dataset.schema import FEATURE_NAMES
    rows,provenance=load_native(Path(__file__).resolve().parents[1]/'datasets/sentinel-apps-v3')
    assert len(rows)==1059 and len({s.capture_id for s in rows})==39
    assert all(len(s.features)==15 for s in rows)
    assert any(s.features[FEATURE_NAMES.index('entropy_mean')] is None for s in rows)
    assert provenance['feature_profile']=='sentinel_collector_v1'
    assert len(provenance['manifest_sha256'])==64


def test_native_training_is_reloadable_and_test_labels_do_not_change_selection(tmp_path,ml_dependencies):
    from monitor.ml.native import train_native,Candidate
    rows=examples();options=dict(candidates=(Candidate(2,1,1),Candidate(3,1,5)),n_estimators=30,early_stopping_rounds=5)
    report=train_native(rows,tmp_path/'one',{'source':'synthetic regression fixture'},**options)
    changed=[replace(s,label=1-s.label) if s.partition=='test' else s for s in rows]
    other=train_native(changed,tmp_path/'two',{'source':'synthetic regression fixture'},**options)
    assert report['test']['confusion_matrix']==[[12,0],[0,12]]
    assert report['test_capture']['confusion_matrix']==[[3,0],[0,3]]
    assert report['threshold']==other['threshold'] and report['selected_candidate']==other['selected_candidate']
    assert (tmp_path/'one/model.json').read_bytes()==(tmp_path/'two/model.json').read_bytes()
    assert report['reload_max_abs_error']==0
    assert report['live_enabled'] is False and report['promotion_ready'] is False
    assert len(report['candidates'])==2
    assert json.loads((tmp_path/'one/metadata.json').read_text())['model_sha256']==report['model_sha256']
    with pytest.raises(FileExistsError):train_native(rows,tmp_path/'one',{},**options)


@pytest.mark.parametrize('leak',['capture','family'])
def test_native_training_rejects_cross_partition_group_leaks(tmp_path,leak,ml_dependencies):
    from monitor.ml.native import train_native
    rows=examples();index=next(i for i,s in enumerate(rows) if s.partition=='test')
    rows[index]=replace(rows[index],**({'capture_id':rows[0].capture_id} if leak=='capture' else {'family':rows[0].family}))
    with pytest.raises(ValueError,match='partition|capture'):train_native(rows,tmp_path/'bad',{})
    assert not (tmp_path/'bad').exists()


@pytest.mark.parametrize('value',[float('nan'),float('inf'),-1,True,None])
def test_native_training_rejects_invalid_required_measurements(tmp_path,value,ml_dependencies):
    from monitor.ml.native import train_native
    rows=examples();values=list(rows[0].features);values[0]=value;rows[0]=replace(rows[0],features=tuple(values))
    with pytest.raises(ValueError,match='feature|measurement'):train_native(rows,tmp_path/'bad',{})


def test_threshold_does_not_trade_a_benign_capture_for_recall():
    from monitor.ml.native import zero_false_positive_threshold
    threshold=zero_false_positive_threshold([0,0,1,1],[.1,.8,.7,.95])
    assert .8<threshold<=.95
    assert zero_false_positive_threshold([0,1],[.8,.8])>.8


def test_native_training_failed_write_leaves_no_partial_model(tmp_path,monkeypatch,ml_dependencies):
    import xgboost
    from monitor.ml.native import train_native,Candidate
    def fail(self,path):
        Path(path).write_text('partial')
        raise OSError('simulated output failure')
    monkeypatch.setattr(xgboost.XGBClassifier,'save_model',fail)
    with pytest.raises(OSError,match='output failure'):
        train_native(examples(),tmp_path/'run',{},candidates=(Candidate(2,1,1),),n_estimators=10,early_stopping_rounds=3)
    assert not (tmp_path/'run').exists()


@pytest.mark.parametrize('benign',[0.,.1,.8,.9409689903259277,1.])
def test_native_threshold_remains_above_benign_in_default_xgboost_dtype(benign):
    np=pytest.importorskip('numpy')
    from monitor.ml.native import zero_false_positive_threshold
    scores=np.asarray([benign,1.],dtype=np.float32)
    threshold=zero_false_positive_threshold([0,1],scores.astype(float))
    assert not bool((scores>=threshold)[0])
    assert not bool((scores.astype(float)>=threshold)[0])


def test_published_native_model_default_scores_preserve_validation_boundary(ml_dependencies):
    import numpy as np
    from monitor.ml.native import load_native
    from monitor.ml.office_check import load_frozen_model
    project=Path(__file__).resolve().parents[1]
    samples,_=load_native(project/'datasets/sentinel-apps-v3')
    validation=[s for s in samples if s.partition=='validation']
    model,meta=load_frozen_model(project/'models/sentinel-native-xgb-v2')
    scores=model.predict_proba(np.asarray([s.features for s in validation],dtype=float))[:,1]
    benign=np.asarray([s.label==0 for s in validation])
    assert int(((scores>=meta['threshold']) & benign).sum())==0
    assert int(((scores.astype(float)>=meta['threshold']) & benign).sum())==0
