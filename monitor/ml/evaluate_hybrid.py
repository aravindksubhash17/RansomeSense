"""Held-out classification and live disposable-file early-detection measurements."""
import argparse
from datetime import datetime, timezone
import json
import math
from pathlib import Path
import random
import statistics
import tempfile
import threading
import time

from monitor.dataset.schema import FEATURE_NAMES
from monitor.ml.hybrid import HybridEngine, write_json, fuse, feature_matrix


def distribution(values):
    if not values:
        return dict(count=0, mean=None, median=None, p95=None)
    values = sorted(values)
    return dict(count=len(values), mean=statistics.mean(values), median=statistics.median(values),
                p95=values[max(0, math.ceil(len(values)*.95)-1)])


def summarize_episodes(episodes):
    attacks = [e for e in episodes if e['label'] == 1]
    benign = [e for e in episodes if e['label'] == 0]
    result = []
    for e in episodes:
        if e['label'] not in (0, 1) or (e['detected_at'] is not None and e['detected_at'] < e['started_at']):
            raise ValueError('Invalid episode label or timestamp')
        detected = e['detected_at']
        result.append(dict(e, latency_seconds=detected-e['started_at'] if detected is not None else None,
                           lead_before_damage_seconds=e['damage_at']-detected
                           if detected is not None and e['damage_at'] is not None else None))
    found = [e for e in result if e['label'] == 1 and e['detected_at'] is not None]
    return dict(episodes=result, attack_episodes=len(attacks), benign_episodes=len(benign),
                recall=len(found)/len(attacks) if attacks else None,
                false_positive_rate=sum(e['detected_at'] is not None for e in benign)/len(benign) if benign else None,
                missed_attacks=len(attacks)-len(found),
                early_detection_rate=sum(e['lead_before_damage_seconds'] is not None and e['lead_before_damage_seconds'] > 0
                                         for e in found)/len(attacks) if attacks else None,
                detection_latency_seconds=distribution([e['latency_seconds'] for e in found]))


def classification(labels, predictions):
    tn = sum(y == 0 and not p for y, p in zip(labels, predictions))
    fp = sum(y == 0 and p for y, p in zip(labels, predictions))
    fn = sum(y == 1 and not p for y, p in zip(labels, predictions))
    tp = sum(y == 1 and p for y, p in zip(labels, predictions))
    return dict(confusion_matrix=[[tn,fp],[fn,tp]], recall=tp/(tp+fn) if tp+fn else None,
                false_positive_rate=fp/(fp+tn) if fp+tn else None,
                precision=tp/(tp+fp) if tp+fp else None, rows=len(labels),
                accuracy=(tp+tn)/len(labels) if labels else None,
                f1=2*tp/(2*tp+fp+fn) if 2*tp+fp+fn else None)


def evaluate_dataset(engine, data):
    from monitor.ml.benchmark_data import validate_dataset
    from monitor.server.rules import score, RuleConfig
    validate_dataset(data)
    selected = [r for r in data.rows if r.partition == 'test' and r.features[0] > 0]
    results, rules, timings, without_colpr = [], [], [], []
    for row in selected:
        features = dict(zip(FEATURE_NAMES,row.features))
        # Dataset stores the count at the default entropy threshold, not per-file deltas.
        rule_features = dict(features, modified_entropy_increases=[1.]*int(features['modified_entropy_increase_files']))
        started = time.thread_time()
        decision = score(rule_features, RuleConfig())
        rule_ms = (time.thread_time()-started)*1000
        result = engine.evaluate(features, rule_score=decision['score'])
        results.append(result)
        without_colpr.append(fuse(decision['score'], *(result['models'][name]['flagged']
                             for name in ('xgboost','random_forest','autoencoder')))['alert'])
        rules.append(decision['score'] >= 40)
        timings.append(rule_ms)
    labels = [r.label for r in selected]
    captures = {}
    for row, result in zip(selected,results):
        previous = captures.setdefault(row.group, dict(label=0, prediction=False))
        previous['label'] = max(previous['label'],row.label)
        previous['prediction'] |= result['alert']
    contrastive_cost = None
    if engine.colpr and selected:
        matrix = feature_matrix([dict(zip(FEATURE_NAMES,r.features)) for r in selected])
        wall = []
        for vector in matrix:
            started = time.perf_counter()
            engine.colpr.predict(vector[None, :])
            wall.append((time.perf_counter()-started)*1000)
        # Aggregate repeated calls so Windows' coarse CPU timer is useful even
        # for this tiny model. This is inference measurement, never fitting.
        cpu_started = time.thread_time()
        for _ in range(20):
            for vector in matrix:
                engine.colpr.predict(vector[None, :])
        contrastive_cost = dict(wall_ms=distribution(wall),
            mean_cpu_ms=(time.thread_time()-cpu_started)*1000/(20*len(selected)),
            cpu_window_predictions=20*len(selected),
            note='Standalone one-window inference with cached arrays; excludes loading/training. CPU mean aggregates 20 passes and includes loop overhead; Windows CPU timers are quantized.')
    return dict(partition='test only; active windows', window=classification(labels,[r['alert'] for r in results]),
                capture=classification([r['label'] for r in captures.values()],[r['prediction'] for r in captures.values()]),
                component_metrics={name:classification(labels,[r['models'][name]['flagged'] for r in results])
                                   for name in engine.model_names},
                without_colpr=classification(labels,without_colpr),
                contrastive_inference=contrastive_cost,
                aggregate_rule_reference=classification(labels,rules),
                rule_reference_note='Default aggregate rules; live rolling/Git context is evaluated in live simulations, not reconstructed from CSV.',
                hybrid_cpu_ms_per_window=distribution([r['cpu_ms'] for r in results]),
                hybrid_wall_ms_per_window=distribution([r['inference_ms'] for r in results]),
                aggregate_rules_cpu_ms_per_window=distribution(timings),
                cpu_measurement_note='Thread CPU counters are quantized on Windows. Use total CPU / window count (mean), not per-window median/p95; wall latency is measured separately.',
                explanation_failures=sum('explanation_error' in m for r in results for m in r['models'].values()),
                limitation='Overlapping windows are not independent samples; capture-level metrics are also reported. Controlled attacks, not real malware.')


def simulate(engine, scenario, *, interval=.05, damage_fraction=.2, timeout=18):
    """Only generated temporary fixtures; no user-supplied watched root is accepted.

    Real OS watcher -> Store -> same hybrid engine -> persisted alert. Transport
    is in-process, so this is NOT a network/VM latency benchmark.
    """
    from monitor.agent.collector import Collector
    from monitor.contracts import utcnow
    from monitor.server.db import Store
    from monitor.server.views import history
    if scenario not in ('benign','rename','overwrite','delete') or not 0 < damage_fraction <= 1 or not .01 <= interval <= 1:
        raise ValueError('Invalid controlled simulation settings')
    with tempfile.TemporaryDirectory(prefix='sentinel-hybrid-eval-') as temporary:
        base = Path(temporary)
        root = base/'fixtures'
        root.mkdir()
        files = [root/f'fixture-{i:03d}.txt' for i in range(80)]
        for path in files:
            path.write_bytes(b'Controlled disposable document.\n'*150)
        store = Store(base/'server.db', hybrid=engine)
        store.provision_endpoint('evaluation')
        collector = Collector(root, lambda event:store.ingest('evaluation',[event],utcnow()))
        stop = threading.Event()
        failures = []
        first_visible = []
        def maintenance():
            while not stop.is_set():
                try:
                    store.close_due_windows(utcnow())
                    # Read only after transaction commit. Do not use the maintenance
                    # invocation timestamp as if inference and persistence were free.
                    if not first_visible and history(store,'alerts','evaluation',None,1)['items']:
                        first_visible.append(time.time())
                except Exception as error:
                    failures.append(type(error).__name__)
                stop.wait(.25)
        worker = threading.Thread(target=maintenance,daemon=True)
        collector.start()
        started = None
        try:
            if not collector.baseline_scan_complete.wait(20):
                raise RuntimeError('Simulation baseline did not finish')
            # Phase relative to bucket closure is recorded rather than hidden.
            started = time.time()
            cpu = time.process_time()
            changes = []
            rng = random.Random(20261208)
            worker.start()
            for index,path in enumerate(files[:3 if scenario == 'benign' else 60]):
                if scenario == 'rename':
                    path.rename(path.with_suffix('.demo'))
                elif scenario == 'delete':
                    path.unlink()
                else:
                    path.write_bytes(rng.randbytes(4096) if scenario == 'overwrite' else b'Ordinary edited document.\n'*150)
                changes.append(time.time())
                time.sleep(interval)
            # Wait through closure even if an early rule alert arrived already.
            deadline = changes[-1]+12
            while time.time() < min(deadline, started+timeout):
                time.sleep(.1)
            collector.stop()
            store.close_due_windows(utcnow())
            alerts = history(store,'alerts','evaluation',None,200)['items']
            detected = first_visible[0] if first_visible else time.time() if alerts else None
            threshold = math.ceil(len(files)*damage_fraction)
            damage = changes[threshold-1] if scenario != 'benign' and len(changes) >= threshold else None
            elapsed = time.time()-started
            cpu_seconds = time.process_time()-cpu
            if failures or collector.dropped_events or collector.collection_errors or store.hybrid_error:
                raise RuntimeError('Simulation collection/detection failed; refusing to report valid metrics: '
                    f'maintenance={failures}, dropped={collector.dropped_events}, '
                    f'collection_errors={collector.collection_errors}, model_error={store.hybrid_error}')
            return dict(scenario=scenario, label=int(scenario!='benign'), started_at=started, detected_at=detected,
                        damage_at=damage, damage_definition=f'{threshold}/{len(files)} disposable files mutated (proxy, not confirmed encryption)',
                        files_changed_at_detection=sum(t <= detected for t in changes) if detected is not None else None,
                        total_files_mutated=len(changes), bucket_phase_seconds=started%10,
                        alerts=len(alerts), incidents=len(history(store,'incidents',None,None,200)['items']),
                        process_cpu_seconds=cpu_seconds, wall_seconds=elapsed,
                        process_cpu_percent_one_core=100*cpu_seconds/elapsed)
        finally:
            stop.set()
            if worker.is_alive():
                worker.join(timeout=15)
            if not collector.stopping.is_set():
                collector.stop()


def main():
    from monitor.ml.benchmark_data import load_native_data
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--bundle',type=Path,default=Path('models/hybrid-colpr-v1'))
    parser.add_argument('--dataset',type=Path,default=Path('datasets/sentinel-apps-v3'))
    parser.add_argument('--out',type=Path,required=True)
    parser.add_argument('--simulate',action='store_true',help='Run real watcher on generated disposable fixtures (~1 minute per repetition)')
    parser.add_argument('--repetitions',type=int,default=1)
    args = parser.parse_args()
    if not 1 <= args.repetitions <= 10:
        parser.error('Repetitions must be 1..10')
    engine = HybridEngine(args.bundle)
    report = dict(recorded_at=datetime.now(timezone.utc).isoformat(),model_version=engine.version,
                  held_out=evaluate_dataset(engine,load_native_data(args.dataset)),
                  live_simulations=None, real_malware_tested=False)
    if args.simulate:
        episodes = []
        for repeat in range(args.repetitions):
            for scenario in ('benign','rename','overwrite','delete'):
                print(f'Evaluating {scenario}, repetition {repeat+1}',flush=True)
                episodes.append(simulate(engine,scenario))
        report['live_simulations'] = summarize_episodes(episodes)
    args.out.parent.mkdir(parents=True,exist_ok=True)
    write_json(args.out,report)
    print(f'Evaluation saved: {args.out}')


if __name__ == '__main__':
    main()
