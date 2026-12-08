"""Grouped, validation-selected native XGBoost experiment; never enables live ML."""
import argparse
from collections import Counter,defaultdict
import csv
from dataclasses import dataclass,asdict
from datetime import datetime,timezone
import hashlib
import importlib.metadata
import json
import math
from pathlib import Path
import struct
import tempfile

from monitor.dataset.schema import FEATURE_NAMES,PROFILE,WINDOW_SECONDS
from monitor.dataset.build import verify_dataset
from monitor.dataset.expand import verify_expansion
from monitor.ml.train import _metrics


@dataclass(frozen=True)
class NativeSample:
    capture_id: str
    family: str
    partition: str
    label: int
    features: tuple


@dataclass(frozen=True)
class Candidate:
    max_depth: int
    min_child_weight: float
    reg_lambda: float


CANDIDATES=tuple(Candidate(depth,child,regularization) for depth in (2,3)
                 for child,regularization in ((1,1),(5,1),(1,5)))
NULLABLE={'entropy_mean','positive_entropy_delta'}


def sha256(path):
    with Path(path).open('rb') as stream:return hashlib.file_digest(stream,'sha256').hexdigest()


def _json(path,value):
    Path(path).write_text(json.dumps(value,indent=2,allow_nan=False)+'\n',encoding='utf-8')


def load_native(directory):
    root=Path(directory).resolve()
    manifest=json.loads((root/'manifest.json').read_text(encoding='utf-8'))
    if manifest.get('schema_version')==3:verification=verify_expansion(root)
    elif manifest.get('schema_version')==2:verification=verify_dataset(root)
    else:raise ValueError('Unsupported native dataset schema')
    samples=[]
    with (root/'features.csv').open(newline='',encoding='utf-8') as stream:
        for row in csv.DictReader(stream):
            if row['training_eligible']!='True':continue
            values=tuple(None if row[name]=='' else float(row[name]) for name in FEATURE_NAMES)
            samples.append(NativeSample(row['capture_id'],row['split_group'],row['partition'],int(row['target_behavior']),values))
    validate_samples(samples)
    return samples,dict(dataset=str(root),manifest_sha256=sha256(root/'manifest.json'),
                        feature_profile=PROFILE,verification=verification,
                        schema_sha256=sha256(root/'schema.json'),files=manifest['files'])


def validate_samples(samples):
    owners={};families={};capture_families={}
    split={name:[] for name in ('train','validation','test')}
    for index,sample in enumerate(samples):
        if (not sample.capture_id or not sample.family or sample.partition not in split
                or type(sample.label) is not int or sample.label not in (0,1)):
            raise ValueError('Invalid capture/partition/label')
        for key,mapping in ((sample.capture_id,owners),(sample.family,families)):
            if key in mapping and mapping[key]!=sample.partition:raise ValueError('Capture/family appears in multiple partitions')
            mapping[key]=sample.partition
        if sample.capture_id in capture_families and capture_families[sample.capture_id]!=sample.family:
            raise ValueError('Capture has conflicting families')
        capture_families[sample.capture_id]=sample.family
        if len(sample.features)!=len(FEATURE_NAMES):raise ValueError('Wrong native feature order/length')
        for name,value in zip(FEATURE_NAMES,sample.features):
            if value is None and name in NULLABLE:continue
            if type(value) not in (float,int) or not math.isfinite(value) or value<0:
                raise ValueError(f'Invalid native feature measurement: {name}')
        split[sample.partition].append(index)
    if any({samples[i].label for i in indices}!={0,1} for indices in split.values()):
        raise ValueError('Each partition needs both native behavior classes')
    return split


def zero_false_positive_threshold(labels,scores):
    if (len(labels)!=len(scores) or set(labels)!={0,1}
            or any(not math.isfinite(float(p)) or not 0<=p<=1 for p in scores)):
        raise ValueError('Validation needs both classes and finite scores')
    # XGBoost emits float32. A float64 nextafter threshold can round back onto
    # the benign maximum in a normal NumPy float32 comparison. Freeze the next
    # float32 value instead; it is also exactly representable in float64/JSON.
    maximum=max(0.,max(float(p) for y,p in zip(labels,scores) if y==0))
    bits=int.from_bytes(struct.pack('>f',maximum),'big')
    return struct.unpack('>f',(bits+1).to_bytes(4,'big'))[0]


def metrics(labels,scores,threshold):
    report=_metrics(labels,scores,threshold)
    report['simulated_attack']=report.pop('ransomware')
    return report


def capture_metrics(samples,scores,threshold):
    grouped=defaultdict(list)
    for sample,score in zip(samples,scores):grouped[sample.capture_id].append((sample,float(score)))
    captures={}
    for capture,rows in grouped.items():
        positive=any(s.label for s,_ in rows)
        # Detection of an attack-simulation capture must include an actual
        # positive window, not only an idle/background window in that capture.
        maximum=max(score for s,score in rows if s.label or not positive)
        captures[capture]=dict(label=int(positive),score=maximum,prediction=int(maximum>=threshold),
                               family=rows[0][0].family,windows=len(rows))
    return metrics([r['label'] for r in captures.values()],[r['score'] for r in captures.values()],threshold),captures


def train_native(samples,output,provenance,*,seed=20261208,candidates=CANDIDATES,n_estimators=200,early_stopping_rounds=20):
    import numpy as np
    import xgboost as xgb
    from sklearn.metrics import log_loss

    samples=list(samples);split=validate_samples(samples)
    candidates=tuple(candidates)
    if (not candidates or len(candidates)>20 or not 1<=early_stopping_rounds<=n_estimators<=1000
            or type(seed) is not int or not 0<=seed<2**32
            or any(type(c.max_depth) is not int or not 1<=c.max_depth<=6
                   or not math.isfinite(c.min_child_weight) or not 0<=c.min_child_weight<=100
                   or not math.isfinite(c.reg_lambda) or not 0<=c.reg_lambda<=100 for c in candidates)):
        raise ValueError('Invalid bounded native training configuration')
    output=Path(output).resolve()
    if output.exists():raise FileExistsError(output)
    output.parent.mkdir(parents=True,exist_ok=True)
    matrix=np.asarray([s.features for s in samples],dtype=float)
    target=np.asarray([s.label for s in samples],dtype=int)
    train,val,test=(split[k] for k in ('train','validation','test'))
    counts=Counter(samples[i].capture_id for i in train)
    weights=np.asarray([len(train)/(len(counts)*counts[samples[i].capture_id]) for i in train])
    class_ratio=float(weights[target[train]==0].sum()/weights[target[train]==1].sum())
    validation_samples=[samples[i] for i in val]
    summaries=[];winner=None
    for index,candidate in enumerate(candidates):
        params=dict(**asdict(candidate),n_estimators=n_estimators,learning_rate=.1,n_jobs=2,random_state=seed,
                    tree_method='hist',device='cpu',objective='binary:logistic',eval_metric='logloss',
                    scale_pos_weight=class_ratio,subsample=1.,colsample_bytree=1.)
        stop=xgb.callback.EarlyStopping(rounds=early_stopping_rounds,metric_name='logloss',data_name='validation_0',save_best=True)
        model=xgb.XGBClassifier(**params,callbacks=[stop])
        model.fit(matrix[train],target[train],sample_weight=weights,eval_set=[(matrix[val],target[val])],verbose=False)
        scores=model.predict_proba(matrix[val])[:,1].astype(float)
        threshold=zero_false_positive_threshold(target[val],scores)
        window=metrics(target[val],scores,threshold)
        capture,_=capture_metrics(validation_samples,scores,threshold)
        loss=float(log_loss(target[val],scores,labels=[0,1]))
        summary=dict(index=index,parameters=asdict(candidate),threshold=threshold,validation=window,
                     validation_capture=capture,validation_logloss=loss,best_iteration=int(model.best_iteration))
        summaries.append(summary)
        rank=(capture['recall'],window['recall'],-loss,-index)
        if winner is None or rank>winner[0]:winner=(rank,index,model,threshold,params)
    _,selected,model,threshold,params=winner
    # The held-out test matrix is first scored only after all selection is frozen.
    scores=model.predict_proba(matrix[test])[:,1].astype(float)
    test_samples=[samples[i] for i in test]
    grouped,test_captures=capture_metrics(test_samples,scores,threshold)
    nonempty=[j for j,s in enumerate(test_samples) if s.features[0]>0]
    with tempfile.TemporaryDirectory(prefix=f'.{output.name}.training-',dir=output.parent) as temporary:
        owned=Path(temporary).resolve()
        if owned.parent!=output.parent:raise ValueError('Invalid artifact staging directory')
        stage=owned/'artifact';stage.mkdir()
        model.save_model(stage/'model.json')
        restored=xgb.XGBClassifier();restored.load_model(stage/'model.json')
        restored_scores=restored.predict_proba(matrix[test])[:,1].astype(float)
        error=float(np.max(np.abs(scores-restored_scores)))
        if error>1e-7:raise RuntimeError('Saved native model failed reload verification')
        assignments={name:dict(rows=len(indices),captures=sorted({samples[i].capture_id for i in indices}),
                                families=sorted({samples[i].family for i in indices}),
                                class_counts=dict(Counter(str(samples[i].label) for i in indices))) for name,indices in split.items()}
        report=dict(artifact_version=1,status='offline_native_candidate',model_type='XGBoost CPU',
                    created_at=datetime.now(timezone.utc).isoformat(),feature_profile=PROFILE,feature_names=list(FEATURE_NAMES),
                    window_seconds=WINDOW_SECONDS,native_feature_compatible=True,live_enabled=False,promotion_ready=False,
                    label_definition='Controlled benign/idle=0; observed attack-simulation window=1. No genuine attack samples.',
                    selection='Maximize validation positive-capture recall, then window recall, then minimize logloss; zero benign validation windows flagged.',
                    seed=seed,selected_candidate=selected,candidates=summaries,threshold=threshold,
                    threshold_score_dtype='float32',fitted_parameters=params,
                    early_stopping_rounds=early_stopping_rounds,weighting='Equal capture influence; class ratio calculated on training weights only.',
                    validation=summaries[selected]['validation'],validation_capture=summaries[selected]['validation_capture'],
                    test=metrics(target[test],scores,threshold),test_capture=grouped,
                    test_nonempty=metrics([test_samples[j].label for j in nonempty],[scores[j] for j in nonempty],threshold) if nonempty else None,
                    constant_benign_test=metrics(target[test],[0.]*len(test),.5),
                    partitions=assignments,model_sha256=sha256(stage/'model.json'),reload_max_abs_error=error,
                    source_manifest_sha256=provenance.get('manifest_sha256'),
                    feature_importance=dict(zip(FEATURE_NAMES,map(float,model.feature_importances_))),
                    versions={name:importlib.metadata.version(name) for name in ('xgboost-cpu','scikit-learn','numpy')},
                    limitations=['Single host, controlled workload families and very few independent positive captures.',
                                 'Only simulated positive behavior; genuine ransomware sensitivity is unmeasured.',
                                 'Overlapping windows are correlated; zero validation false positives is not a production guarantee.',
                                 'Prefix-only sampling can miss changes beyond64KiB; unavailable entropy remains NaN.',
                                 'Model scores are uncalibrated. Working live rules are not replaced.'])
        _json(stage/'provenance.json',provenance);_json(stage/'splits.json',assignments)
        _json(stage/'test-captures.json',test_captures);_json(stage/'training-history.json',model.evals_result())
        with (stage/'test-predictions.csv').open('w',newline='',encoding='utf-8') as stream:
            writer=csv.writer(stream);writer.writerow(['capture_id','family','label','score','prediction'])
            writer.writerows((s.capture_id,s.family,s.label,float(p),int(p>=threshold)) for s,p in zip(test_samples,scores))
        with (stage/'features.csv').open('w',newline='',encoding='utf-8') as stream:
            writer=csv.writer(stream);writer.writerow(['capture_id','family','partition','label',*FEATURE_NAMES])
            writer.writerows((s.capture_id,s.family,s.partition,s.label,*s.features) for s in samples)
        _json(stage/'metadata.json',report)
        if output.exists():raise FileExistsError(output)
        stage.rename(output)
    return report


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--dataset',type=Path,required=True);parser.add_argument('--output',type=Path,required=True)
    parser.add_argument('--seed',type=int,default=20261208);args=parser.parse_args()
    samples,provenance=load_native(args.dataset)
    print(f'Verified {len(samples)} windows / {len({s.capture_id for s in samples})} captures; comparing six validation-only candidates.',flush=True)
    report=train_native(samples,args.output,provenance,seed=args.seed)
    print(json.dumps({k:report[k] for k in ('status','selected_candidate','threshold','validation','test','test_capture','promotion_ready')},indent=2),flush=True)


if __name__=='__main__':main()
