"""Offline diagnostic: fixed measurement windows and isolated native Store replay, no network."""
import argparse
from collections import Counter
from dataclasses import asdict
from datetime import timedelta
import json
from pathlib import Path
import tempfile

from monitor.contracts import Event
from monitor.dataset.expand import verify_expansion
from monitor.dataset.schema import aware,make_windows
from monitor.server.db import Store
from monitor.server.rule_evidence import rule_features
from monitor.server.rules import POLICY_VERSION,RuleConfig,score

parser=argparse.ArgumentParser(description=__doc__)
parser.add_argument('--dataset',type=Path,required=True)
parser.add_argument('--scratch',type=Path,required=True)
parser.add_argument('--output',type=Path,required=True)
args=parser.parse_args()
verification=verify_expansion(args.dataset)
manifest=json.loads((args.dataset/'manifest.json').read_text(encoding='utf-8'))
config=RuleConfig();result=[];args.scratch.mkdir(parents=True,exist_ok=True)
for entry in manifest['captures']:
    meta=json.loads((args.dataset/entry['metadata']).read_text(encoding='utf-8'))
    if meta.get('capture_kind')!='real_application':continue
    records=[json.loads(line) for line in (args.dataset/entry['raw']).read_text(encoding='utf-8').splitlines()]
    parsed=[(aware(r['received_at']),Event.model_validate(r['event'])) for r in records]
    windows=make_windows(records,start=meta['started_at'],end=meta['finished_at'],source_kind='controlled_benign')
    decisions=[]
    for window in windows:
        left,right=aware(window['window_start']),aware(window['window_end'])
        events=[e for received,e in parsed if left<=received<=right and e.source=='live' and -30<=(received-e.observed_at).total_seconds()<=30]
        decisions.append(score(rule_features(events),config))
    temporary=Path(tempfile.mkdtemp(prefix='rule-audit-',dir=args.scratch))
    store=Store(temporary/'server.sqlite3',rules=config)
    store.provision_endpoint('generated-fixture')
    for received,event in sorted(parsed,key=lambda item:item[0]):store.ingest('generated-fixture',[event],received)
    closed=store.close_due_windows(aware(meta['finished_at'])+timedelta(seconds=30))
    with store.connection() as db:
        alerts=[json.loads(row['payload']) for row in db.execute('SELECT payload FROM alerts ORDER BY bucket')]
    result.append(dict(capture_id=meta['capture_id'],application=meta['scenario'],program=meta['workload']['program'],
                       seconds=(aware(meta['finished_at'])-aware(meta['started_at'])).total_seconds(),
                       events=len(records),event_kinds=dict(Counter(e.kind for _,e in parsed)),
                       sampling_statuses=dict(Counter(e.sample_status for _,e in parsed)),
                       entropy_missing=sum(e.entropy is None for _,e in parsed),
                       quality=meta['quality'],rounds_completed=meta['workload']['rounds_completed'],
                       measurement_windows=len(windows),nonempty_measurement_windows=sum(w['total']>0 for w in windows),
                       measurement_alert_windows=sum(d['score']>=40 for d in decisions),
                       measurement_max_score=max(d['score'] for d in decisions),
                       native_offline_closed_buckets=closed,native_offline_alerts=len(alerts),
                       native_offline_alert_evidence=[dict(score=a['score'],severity=a['severity'],rules=a['rules']) for a in alerts]))
by_app={}
for name in sorted({r['application'] for r in result}):
    values=[r for r in result if r['application']==name]
    by_app[name]=dict(captures=len(values),seconds=sum(r['seconds'] for r in values),events=sum(r['events'] for r in values),
                      measurement_windows=sum(r['measurement_windows'] for r in values),
                      nonempty_measurement_windows=sum(r['nonempty_measurement_windows'] for r in values),
                      measurement_alert_windows=sum(r['measurement_alert_windows'] for r in values),
                      native_offline_alerts=sum(r['native_offline_alerts'] for r in values),
                      sessions_with_native_offline_alert=sum(r['native_offline_alerts']>0 for r in values),
                      collection_errors=sum(r['quality']['health'].get('collection_errors',0) for r in values),
                      entropy_missing=sum(r['entropy_missing'] for r in values))
report=dict(verification=verification,rules=asdict(config),rule_version=config.version,policy_version=POLICY_VERSION,
            limitations=['Single host, generated files and controlled automation; no human workday or genuine attack samples.',
                         'Overlapping measurement windows are correlated. Idle windows affect rates.',
                         'Offline Store replay uses original local receipt times and current rule selection/consumption, not real transport batching or wall-clock delivery.'],
            applications=by_app,captures=result)
args.output.write_text(json.dumps(report,indent=2,allow_nan=False)+'\n',encoding='utf-8')
print(json.dumps(dict(verification=verification,applications=by_app),indent=2))
