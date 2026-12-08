"""Record installed applications through the native collector on generated files."""
import argparse
from datetime import timedelta
import hashlib
import json
from pathlib import Path
import platform
from threading import Lock
import time
from uuid import uuid4

from monitor.agent.collector import Collector
from monitor.agent.spool import Spool
from monitor.contracts import utcnow
from .applications import APPLICATIONS, RUNNABLE_APPLICATIONS, AppWorkspace, prepare_application, run_application
from .build import collection_quality, digest


def application_quality(health, records, outcome):
    quality = collection_quality(health, records)
    upstream=health.get('observer_queue_at_stop')
    if type(upstream) is not int or upstream<0:quality['reasons'].append('observer_queue_unmeasured')
    elif upstream:quality['reasons'].append('observer_queue_at_stop')
    commands = outcome.get('commands')
    good_commands = isinstance(commands, list) and bool(commands)
    if good_commands:
        for command in commands:
            code = command.get('returncode') if isinstance(command, dict) else None
            accepted = type(code) is int and (1 <= code <= 7 if outcome.get('application') == 'robocopy' else code == 0)
            if not accepted or command.get('timed_out') is not False or command.get('output_limit_exceeded') or command.get('pipe_drain_incomplete'):
                good_commands = False
                break
    rounds=outcome.get('rounds_requested');completed=outcome.get('rounds_completed');evidence=outcome.get('round_evidence')
    completion=(type(rounds) is int and 1<=rounds<=12 and type(completed) is int and completed==rounds
                and isinstance(evidence,list) and len(evidence)==rounds)
    if completion:
        for index,entry in enumerate(evidence):
            files=entry.get('files') if isinstance(entry,dict) else None
            if (not isinstance(entry,dict) or entry.get('index')!=index or entry.get('verified') is not True
                    or not isinstance(files,list) or len(files)<16
                    or any(not isinstance(f,dict) or not isinstance(f.get('path'),str)
                           or not isinstance(f.get('sha256'),str) or len(f['sha256'])!=64 for f in files)):
                completion=False;break
    expected_actions=rounds*(1 if outcome.get('application')=='robocopy' else 2) if completion else 0
    if (outcome.get('success') is not True or type(outcome.get('actions')) is not int or not completion
            or outcome['actions']!=expected_actions or not good_commands or len(commands)!=expected_actions):
        quality['reasons'].append('application_failed')
    quality['training_eligible'] = not quality['reasons']
    return quality


def record_application(workdir, application, *, seed, duration=60):
    if application not in RUNNABLE_APPLICATIONS or type(duration) is not int or not 10 <= duration <= 180:
        raise ValueError('Use a declared application and duration between 10 and 180 seconds')
    workspace = AppWorkspace.create(workdir, seed=seed)
    attempt=dict(capture_id=uuid4().hex,application=application,seed=seed,duration_seconds=duration,status='preparing')
    with workspace.locked():workspace.write_evidence('attempt.json',attempt)
    try:
        meta,records=_record_application(workspace,application,seed=seed,duration=duration,capture_id=attempt['capture_id'])
    except BaseException as error:
        attempt.update(status='incomplete',error=f'{type(error).__name__}: {error}')
        with workspace.locked():workspace.write_evidence('attempt.json',attempt)
        raise
    attempt.update(status='complete',training_eligible=meta['quality']['training_eligible'])
    with workspace.locked():workspace.write_evidence('attempt.json',attempt)
    return meta,records


def _record_application(workspace,application,*,seed,duration,capture_id):
    records, post_interval = [], []
    mutex = Lock()
    state = dict(started=None, closed=False, warmup_events=0)

    def emit(event):
        with mutex:
            if state['started'] is None:
                state['warmup_events'] += 1
                return
            received = state['started'] + timedelta(seconds=time.monotonic() - state['begin'])
            record = dict(received_at=received.isoformat(), event=event.model_dump(mode='json'))
            if not state['closed'] and received <= state['finished']:
                records.append(record)
            else:
                post_interval.append(record)

    with workspace.locked():
        spool = Spool(workspace.state / 'baseline.db')
        collector = Collector(workspace.root, emit, spool.increment, sample_report=spool.record_sample, baseline_store=spool)
        prepare_application(workspace, application)
        collector.start()
        try:
            deadline = time.monotonic() + 30
            while not (collector.baseline_scan_complete.is_set() and spool.stats()['baseline_status'] == 'ready'
                       and not collector.queue.unfinished_tasks and not collector.pending_samples
                       and not collector.observer.event_queue.unfinished_tasks):
                if time.monotonic() > deadline:
                    raise RuntimeError('Baseline warmup did not become ready')
                time.sleep(.02)
            time.sleep(.2)
            with mutex:
                started = utcnow()
                begin = time.monotonic()
                finished = started + timedelta(seconds=duration)
                state.update(started=started, begin=begin, finished=finished)
            time.sleep(1)
            try:
                workload = run_application(workspace, application, active_seconds=min(120, max(0, duration-20)),
                                           rounds=6 if duration >= 30 else 1)
            except Exception as error:
                progress=workspace.state/'application-progress.json'
                workload=json.loads(progress.read_text(encoding='utf-8')) if progress.exists() else dict(
                    application=application,family=APPLICATIONS[application]['family'],actions=0,commands=[],generated_files_only=True)
                workload.update(success=False,error=f'{type(error).__name__}: {error}')
            overran = time.monotonic() - begin > duration
            while (remaining := duration - (time.monotonic() - begin)) > 0:
                time.sleep(min(.1, remaining))
            with mutex:
                state['closed'] = True
            queue_at_stop = collector.queue.unfinished_tasks
            pending_at_stop = len(collector.pending_samples)
            upstream_at_stop = collector.observer.event_queue.unfinished_tasks
            emitters = tuple(collector.observer.emitters)
            live = dict(observer_alive_at_end=collector.observer.is_alive(),
                        emitters_alive_at_end=bool(emitters) and all(e.is_alive() for e in emitters),
                        worker_alive_at_end=collector.worker.is_alive())
        finally:
            with mutex:
                state['closed'] = True
            collector.stop()
        workspace.validate()
        artifacts = [dict(path=p.relative_to(workspace.root).as_posix(), bytes=p.stat().st_size, sha256=digest(p))
                     for folder in ('outputs', 'working') for p in sorted((workspace.root/folder).rglob('*'))
                     if p.is_file() and '.git' not in p.relative_to(workspace.root).parts]
        health = spool.stats()
        health.update(collector_queue_at_stop=queue_at_stop, pending_samples_at_stop=pending_at_stop,observer_queue_at_stop=upstream_at_stop,
                      collector_dropped_events=collector.dropped_events, workload_overran=overran,
                      events_after_interval=len(post_interval), **live,
                      shutdown_incomplete=(collector.observer.is_alive() or collector.worker.is_alive()
                                           or any(e.is_alive() for e in emitters)))
        meta = dict(capture_id=capture_id, capture_kind='real_application', source_kind='real_application',
                    recording_protocol='native_application_v3',
                    scenario=application, application_family=APPLICATIONS[application]['family'], seed=seed,
                    started_at=started.isoformat(), finished_at=finished.isoformat(), workload=workload,
                    warmup_events_discarded=state['warmup_events'], post_interval_events=post_interval,
                    quality=application_quality(health, records, workload), artifact_evidence=artifacts,
                    environment=dict(host_group=hashlib.sha256(platform.node().encode()).hexdigest()[:16],
                                     os=platform.platform(), python=platform.python_version()),
                    provenance='Controlled launch of an installed application on generated files; no process attribution in sensor events')
        workspace.write_evidence('capture.json',meta)
        workspace.write_text_evidence('events.jsonl',''.join(json.dumps(r, allow_nan=False)+'\n' for r in records))
    return meta, records


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--workdir', type=Path, required=True)
    parser.add_argument('--apps', nargs='+', choices=RUNNABLE_APPLICATIONS, default=list(RUNNABLE_APPLICATIONS))
    parser.add_argument('--repeats', type=int, default=3)
    parser.add_argument('--seconds', type=int, default=60)
    parser.add_argument('--seed', type=int, default=20261208)
    args = parser.parse_args()
    if not 1 <= args.repeats <= 20 or not 10 <= args.seconds <= 180:
        raise ValueError('Invalid recording bounds')
    for index, application in enumerate(args.apps):
        for repeat in range(args.repeats):
            try:
                meta, records = record_application(args.workdir, application, seed=args.seed+100*index+repeat, duration=args.seconds)
                print(json.dumps(dict(application=application, repeat=repeat, capture_id=meta['capture_id'],
                                      events=len(records), quality=meta['quality'])), flush=True)
            except Exception as error:
                print(json.dumps(dict(application=application, repeat=repeat, error=f'{type(error).__name__}: {error}')), flush=True)
                raise


if __name__ == '__main__':
    main()
