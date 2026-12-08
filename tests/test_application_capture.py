from pathlib import Path
import pytest


def healthy():
    return dict(dropped_events=0,active_sampling_errors=0,baseline_scan_errors=0,collector_queue_at_stop=0,
                pending_samples_at_stop=0,collector_dropped_events=0,events_after_interval=0,
                workload_overran=False,shutdown_incomplete=False,observer_alive_at_end=True,
                emitters_alive_at_end=True,worker_alive_at_end=True,baseline_status='ready')


def test_failed_or_noop_application_cannot_be_eligible():
    from monitor.dataset.application_capture import application_quality
    outcome=dict(success=False,actions=0,commands=[])
    quality=application_quality(healthy(),[{'event':'present'}],outcome)
    assert not quality['training_eligible'] and 'application_failed' in quality['reasons']
    outcome.update(success=True)
    assert not application_quality(healthy(),[{}],outcome)['training_eligible']
    outcome.update(actions=1,commands=[dict(returncode=2,timed_out=False)])
    assert not application_quality(healthy(),[{}],outcome)['training_eligible']


def test_native_capture_records_actual_archive_activity_with_evidence(tmp_path):
    from monitor.dataset.application_capture import record_application
    meta,records=record_application(tmp_path,'seven_zip',seed=202,duration=10)
    assert meta['source_kind']=='real_application' and meta['capture_kind']=='real_application'
    assert meta['workload']['success'] and meta['workload']['actions']>=2
    assert meta['quality']['training_eligible'],meta['quality']
    assert records and any(r['event']['kind']=='created' for r in records)
    assert meta['artifact_evidence']
    assert meta['environment']['host_group']
    assert not meta['post_interval_events']
    assert meta['finished_at']!=meta['started_at']
