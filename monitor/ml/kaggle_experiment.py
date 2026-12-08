"""Reproducible 80/20 static-PE experiments; never enables these models live."""
import argparse
from collections import Counter
import csv
from datetime import datetime, timezone
import json
import math
from pathlib import Path
import re
import time
import warnings

from monitor.ml.benchmark_data import Example, PE_FEATURES, PE_PROFILE, pattern_key
from monitor.ml.hybrid import digest, write_json, _ae_scores

HANDLES = ('joebeachcapital/ransomware-attacks/versions/1',
           'amdj3dax/ransomware-detection-data-set/versions/1',
           'cybermaxtools/kevscope-cve-kev-epss-daily/versions/34')


def read_pe(path):
    rows, identities = [], set()
    with Path(path).open(newline='',encoding='utf-8-sig') as stream:
        reader=csv.DictReader(stream)
        if reader.fieldnames != ['FileName','md5Hash',*PE_FEATURES,'Benign']:
            raise ValueError('Unexpected static PE feature schema')
        for item in reader:
            identity=item['md5Hash'].lower()
            if not re.fullmatch('[0-9a-f]{32}',identity) or identity in identities or item['Benign'] not in ('0','1'):
                raise ValueError('Invalid/duplicate identity or class label')
            identities.add(identity)
            if any(not re.fullmatch('[0-9]+',item[n] or '') for n in PE_FEATURES):
                raise ValueError('Invalid static PE measurement')
            values=tuple(int(item[n]) for n in PE_FEATURES)
            group=pattern_key(values)
            rows.append(Example(identity,group,group,'train',1-int(item['Benign']),values))
    return rows


def split_rows(rows, method, seed):
    import numpy as np
    from sklearn.model_selection import train_test_split, StratifiedGroupKFold
    labels=[r.label for r in rows]
    if method == 'stratified_rows':
        fit,test=train_test_split(np.arange(len(rows)),test_size=.2,random_state=seed,stratify=labels)
    elif method == 'grouped_patterns':
        fit,test=next(StratifiedGroupKFold(n_splits=5,shuffle=True,random_state=seed).split(
            np.zeros(len(rows)),labels,[r.group for r in rows]))
    else:
        raise ValueError('Unknown split method')
    if any({rows[i].label for i in partition}!={0,1} for partition in (fit,test)):
        raise ValueError('Each partition must contain both classes')
    return list(map(int,fit)),list(map(int,test))


def wilson(correct, total):
    z=1.96
    p=correct/total
    denominator=1+z*z/total
    center=(p+z*z/(2*total))/denominator
    radius=z*math.sqrt(p*(1-p)/total+z*z/(4*total*total))/denominator
    return [center-radius,center+radius]


def run_experiment(rows, output, method, seed=42):
    import numpy as np
    from sklearn.ensemble import RandomForestClassifier
    from sklearn.neural_network import MLPRegressor
    from sklearn.exceptions import ConvergenceWarning
    from threadpoolctl import threadpool_limits
    from xgboost import XGBClassifier
    from monitor.ml.train import _metrics
    from monitor.ml.model_artifact import save_artifact, load_artifact
    fit,test=split_rows(rows,method,seed)
    root=Path(output);root.mkdir(parents=True,exist_ok=False)
    x=np.asarray([r.features for r in rows],dtype=np.float32)
    y=np.asarray([r.label for r in rows])
    fit_groups={rows[i].group for i in fit}
    overlapping=sum(rows[i].group in fit_groups for i in test)
    counts=lambda indices:dict(Counter('malicious' if rows[i].label else 'benign' for i in indices))
    report=dict(method=method,seed=seed,total_rows=len(rows),train_rows=len(fit),test_rows=len(test),
                training_fraction=len(fit)/len(rows),train_classes=counts(fit),test_classes=counts(test),
                test_rows_with_training_pattern=overlapping,
                identity_overlap=len({rows[i].row_id for i in fit}&{rows[i].row_id for i in test}),
                excluded_predictors=['FileName','md5Hash','Benign'],features=list(PE_FEATURES),
                split_note='Exact 80/20 stratified row split' if method=='stratified_rows' else 'Approximately 80/20 rows: identical feature patterns are indivisible groups',
                threshold_policy='Trees use predeclared 0.5; AE uses 99th percentile of benign training reconstruction error. No test-based threshold tuning.',
                models={})
    scores={}
    with threadpool_limits(limits=1):
        for name,model in (
            ('xgboost',XGBClassifier(n_estimators=128,max_depth=4,learning_rate=.1,tree_method='hist',n_jobs=1,random_state=seed)),
            ('random_forest',RandomForestClassifier(n_estimators=128,max_depth=10,min_samples_leaf=2,n_jobs=1,random_state=seed))):
            start=time.perf_counter();model.fit(x[fit],y[fit]);fit_seconds=time.perf_counter()-start
            start=time.perf_counter();scores[name]=model.predict_proba(x[test])[:,1].astype(float);prediction_seconds=time.perf_counter()-start
            save_artifact(model,root/name,algorithm=name,profile=PE_PROFILE,feature_names=PE_FEATURES,selected_features=PE_FEATURES,threshold=.5)
            restored=load_artifact(root/name,expected_profile=PE_PROFILE,feature_names=PE_FEATURES)
            if not np.allclose(restored.predict_scores(x[test[:100]]),scores[name][:100],atol=1e-6):
                raise ValueError('Saved static model predictions changed')
            metrics=_metrics(y[test],scores[name],.5)
            metrics['malicious']=metrics.pop('ransomware')
            metrics.update(training_seconds=fit_seconds,test_prediction_seconds=prediction_seconds,threshold=.5)
            report['models'][name]=metrics
        benign=[i for i in fit if y[i]==0]
        transformed=np.log1p(x[benign].astype(float))
        mean,scale=transformed.mean(axis=0),transformed.std(axis=0)
        scale[scale<.1]=1.
        standardized=(transformed-mean)/scale
        ae=MLPRegressor(hidden_layer_sizes=(16,6,16),max_iter=150,batch_size=256,learning_rate_init=.003,random_state=seed)
        start=time.perf_counter()
        with warnings.catch_warnings(record=True) as recorded:
            warnings.simplefilter('always',ConvergenceWarning)
            ae.fit(standardized,standardized)
        fit_seconds=time.perf_counter()-start
        payload=dict(mean=mean.tolist(),scale=scale.tolist(),activation='relu',
                     layers=[dict(weights=w.tolist(),bias=b.tolist()) for w,b in zip(ae.coefs_,ae.intercepts_)])
        threshold=float(np.quantile(_ae_scores(payload,x[benign]),.99))
        start=time.perf_counter();scores['autoencoder']=_ae_scores(payload,x[test]);prediction_seconds=time.perf_counter()-start
        ae_flags=scores['autoencoder']>=threshold
        # _metrics supports unbounded scores for AUC, with the separate reconstruction threshold.
        metrics=_metrics(y[test],scores['autoencoder'],threshold)
        metrics['malicious']=metrics.pop('ransomware')
        metrics.update(training_seconds=fit_seconds,test_prediction_seconds=prediction_seconds,threshold=threshold,
                       trained_on_benign_rows=len(benign),converged=not any(issubclass(w.category,ConvergenceWarning) for w in recorded))
        report['models']['autoencoder']=metrics
        write_json(root/'autoencoder.json',dict(feature_profile=PE_PROFILE,feature_names=list(PE_FEATURES),
                    threshold=threshold,live_enabled=False,**payload))
        votes=(scores['xgboost']>=.5).astype(int)+(scores['random_forest']>=.5).astype(int)+ae_flags.astype(int)
        hybrid=_metrics(y[test],votes/3,2/3)
        hybrid['malicious']=hybrid.pop('ransomware')
        hybrid['policy']='At least two of three ML models; no behavioral rules can be evaluated on static PE fields'
        report['models']['ml_agreement']=hybrid
    for metrics in report['models'].values():
        cm=metrics['confusion_matrix']
        metrics['accuracy_wilson_95_interval']=wilson(cm[0][0]+cm[1][1],len(test))
    report['majority_class_accuracy']=max(Counter(y[test]).values())/len(test)
    report['confidence_interval_note']='Row-level Wilson interval; repeated/correlated patterns violate independence, so not a family-generalization guarantee.'
    with (root/'split.csv').open('w',newline='',encoding='utf-8') as stream:
        writer=csv.writer(stream);writer.writerow(['source_row','md5Hash','feature_pattern','partition','malicious_label'])
        test_set=set(test)
        for i,r in enumerate(rows):
            writer.writerow([i,r.row_id,r.group,'test' if i in test_set else 'train',r.label])
    with (root/'test-predictions.csv').open('w',newline='',encoding='utf-8') as stream:
        writer=csv.writer(stream);writer.writerow(['md5Hash','actual_malicious','xgboost','random_forest','autoencoder_error','ml_agreement_prediction'])
        for j,i in enumerate(test):
            writer.writerow([rows[i].row_id,int(y[i]),*[float(scores[n][j]) for n in ('xgboost','random_forest','autoencoder')],int(votes[j]>=2)])
    write_json(root/'report.json',report)
    return report


def audit_csv(path, handle, reason):
    with Path(path).open(newline='',encoding='utf-8-sig') as stream:
        reader=csv.DictReader(stream);columns=reader.fieldnames;rows=list(reader)
    result=dict(dataset=handle,file=Path(path).name,rows=len(rows),columns=columns,sha256=digest(path),
                used_for_detector_training=False,reason=reason)
    if 'known_ransomware_use' in columns:
        result['known_ransomware_use_counts']=dict(Counter(r['known_ransomware_use'] for r in rows))
    return result


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--downloads',type=Path,default=Path('runtime/kaggle-audit/downloads.json'))
    parser.add_argument('--out',type=Path,default=Path('models/kaggle-80-20-v1'))
    parser.add_argument('--report',type=Path,default=Path('docs/kaggle-80-20.json'))
    args=parser.parse_args()
    locations={k:Path(v) for k,v in json.loads(args.downloads.read_text()).items()}
    incident=locations[HANDLES[0]]/'Ransomware Attacks - Ransomware Attacks.csv'
    pe=locations[HANDLES[1]]/'data_file.csv'
    kev=locations[HANDLES[2]]/'kev.csv'
    audits=[audit_csv(incident,HANDLES[0],'Incident history has no benign controls or filesystem/PE feature labels.'),
            audit_csv(kev,HANDLES[2],'Known vs Unknown ransomware use is not malicious vs benign. CVE vulnerability intelligence is not executable or file-event telemetry.'),
            audit_csv(locations[HANDLES[2]]/'recent.csv',HANDLES[2],'CVE metadata and exploitation scores are not file-level ransomware labels.')]
    rows=read_pe(pe)
    report=dict(recorded_at=datetime.now(timezone.utc).isoformat(),dataset=HANDLES[1],source_sha256=digest(pe),
                positive_class='Malicious executable, not independently verified ransomware',
                source_label_mapping={'Benign=1':'benign (0)','Benign=0':'malicious (1)'},
                source_audits=audits,experiments=[],live_model_replaced=False,
                limitations=['No ransomware-family/time labels; cannot claim unseen-family detection.',
                             'Static file classification does not measure live detection latency or damage.',
                             'Experimental thresholds and fixed model settings, not selected on these test results.'])
    for method in ('stratified_rows','grouped_patterns'):
        print('Training '+method,flush=True)
        report['experiments'].append(run_experiment(rows,args.out/method,method))
    args.report.parent.mkdir(parents=True,exist_ok=True)
    write_json(args.report,report)
    print('Saved '+str(args.report))


if __name__=='__main__':
    main()
