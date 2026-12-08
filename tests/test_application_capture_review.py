import json
from pathlib import Path
import sys
import pytest


def test_git_configuration_and_trace_environment_cannot_escape_workspace(tmp_path,monkeypatch):
    from monitor.dataset.applications import AppWorkspace,_git_environment
    workspace=AppWorkspace.create(tmp_path,seed=1)
    for name in ('GIT_TRACE','GIT_TRACE2_EVENT','GIT_CONFIG_COUNT','GIT_CONFIG_KEY_0','GIT_CONFIG_VALUE_0','GIT_NAMESPACE'):
        monkeypatch.setenv(name,str(tmp_path/'outside'))
    env=_git_environment(workspace)
    assert not any(k in env for k in ('GIT_TRACE','GIT_TRACE2_EVENT','GIT_CONFIG_COUNT','GIT_CONFIG_KEY_0','GIT_CONFIG_VALUE_0','GIT_NAMESPACE'))
    assert Path(env['TEMP']).is_relative_to(workspace.state)
    assert Path(env['HOME']).is_relative_to(workspace.state)


def test_each_backup_destination_is_pinned_during_program_write(tmp_path,monkeypatch):
    from monitor.dataset import applications as apps
    workspace=apps.AppWorkspace.create(tmp_path,seed=2)
    real=apps.run_command;observed=[]
    def check(argv,**kwargs):
        if Path(argv[0]).name.lower()=='robocopy.exe':
            destination=Path(argv[2]);blocked=False
            try:destination.rename(destination.with_name(destination.name+'-moved'))
            except OSError:blocked=True
            assert blocked,'Application destination could be replaced while process writes'
            observed.append(True)
        return real(argv,**kwargs)
    monkeypatch.setattr(apps,'run_command',check)
    with workspace.locked():outcome=apps.run_application(workspace,'robocopy',active_seconds=0,rounds=1)
    assert observed and outcome['success']


def test_successful_exit_without_requested_backup_work_is_not_success(tmp_path,monkeypatch):
    from monitor.dataset import applications as apps
    workspace=apps.AppWorkspace.create(tmp_path,seed=3)
    apps.program_evidence('robocopy')
    monkeypatch.setattr(apps,'run_command',lambda *a,**k:dict(returncode=0,timed_out=False,stdout='',stderr=''))
    with workspace.locked():outcome=apps.run_application(workspace,'robocopy',active_seconds=0,rounds=1)
    assert not outcome['success']


def test_upstream_watchdog_backlog_is_not_training_eligible():
    from test_dataset_expansion import app_recording
    from monitor.dataset.application_capture import application_quality
    meta,records=app_recording();health=meta['quality']['health']
    health['observer_queue_at_stop']=3
    assert not application_quality(health,records,meta['workload'])['training_eligible']


def test_missing_round_completion_is_not_training_eligible():
    from test_dataset_expansion import app_recording
    from monitor.dataset.application_capture import application_quality
    meta,records=app_recording();meta['workload'].update(rounds_requested=6,rounds_completed=1)
    assert not application_quality(meta['quality']['health'],records,meta['workload'])['training_eligible']


def test_preparation_failure_leaves_explicit_attempt_audit(tmp_path,monkeypatch):
    from monitor.dataset import application_capture as capture
    def fail(*a,**k):raise RuntimeError('fixture preparation failed')
    monkeypatch.setattr(capture,'prepare_application',fail)
    with pytest.raises(RuntimeError,match='preparation'):capture.record_application(tmp_path,'seven_zip',seed=1,duration=10)
    attempts=list(tmp_path.glob('app-session-*/evidence/attempt.json'))
    assert len(attempts)==1
    assert json.loads(attempts[0].read_text())['status']=='incomplete'


def test_incomplete_sessions_are_not_silently_omitted(tmp_path):
    from monitor.dataset.expand import load_application_captures
    (tmp_path/'app-session-incomplete/evidence').mkdir(parents=True)
    with pytest.raises(ValueError,match='incomplete'):load_application_captures(tmp_path)


def test_command_output_is_bounded_while_child_runs(tmp_path):
    from monitor.dataset.applications import run_command
    result=run_command([sys.executable,'-c','import sys; sys.stdout.write("x"*1000000)'],cwd=tmp_path,max_output_bytes=4096)
    assert result['output_limit_exceeded']
    assert len(result['stdout'].encode())<=8192


@pytest.mark.parametrize('application',['word','excel'])
def test_office_without_proven_process_ownership_never_launches(tmp_path,monkeypatch,application):
    from monitor.dataset import applications as apps
    workspace=apps.AppWorkspace.create(tmp_path,seed=4)
    def forbidden(*a,**k):raise AssertionError('Office launch attempted')
    monkeypatch.setattr(apps,'run_command',forbidden)
    with workspace.locked(),pytest.raises(ValueError,match='unavailable'):
        apps.run_application(workspace,application,active_seconds=0,rounds=1)
