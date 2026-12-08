import json
from pathlib import Path
import zipfile

import pytest


def test_owned_workspace_rejects_replacement_escape_and_unlocked_use(tmp_path):
    from monitor.dataset.applications import AppWorkspace,run_application
    workspace=AppWorkspace.create(tmp_path,seed=11)
    with pytest.raises(ValueError,match='locked'):
        workspace.path('outputs/result.zip')
    with workspace.locked():
        for bad in ('../outside','C:/outside','outputs/../../bad','outputs/file:stream'):
            with pytest.raises(ValueError):workspace.path(bad)
        with pytest.raises(ValueError,match='application'):
            run_application(workspace,'unknown',active_seconds=0,rounds=1)
    root=workspace.root
    root.rename(root.with_name(root.name+'-saved'));root.mkdir()
    with pytest.raises(ValueError,match='identity'):
        with workspace.locked():pass


def test_real_archive_app_creates_readable_archive_and_records_program_evidence(tmp_path):
    from monitor.dataset.applications import AppWorkspace,run_application,discover
    assert discover()['seven_zip']['available']
    workspace=AppWorkspace.create(tmp_path,seed=12)
    with workspace.locked():
        result=run_application(workspace,'seven_zip',active_seconds=0,rounds=1)
    assert result['success'],result
    assert result['application']=='seven_zip' and result['actions']>=2
    assert result['program']['sha256'] and result['program']['version']
    archives=list((workspace.root/'outputs').glob('*.zip'))
    assert len(archives)==1
    with zipfile.ZipFile(archives[0]) as archive:
        assert len(archive.infolist())>=12 and archive.testzip() is None
    assert result['commands'] and all(c['returncode']==0 for c in result['commands'])


def test_bad_bounds_or_existing_output_never_launches_program(tmp_path,monkeypatch):
    from monitor.dataset import applications
    workspace=applications.AppWorkspace.create(tmp_path,seed=13)
    def forbidden(*a,**kw):raise AssertionError('program started')
    monkeypatch.setattr(applications,'run_command',forbidden)
    with workspace.locked():
        with pytest.raises(ValueError):applications.run_application(workspace,'seven_zip',active_seconds=-1,rounds=1)
        with pytest.raises(ValueError):applications.run_application(workspace,'seven_zip',active_seconds=1,rounds=100)
        (workspace.root/'outputs/archive-0.zip').write_bytes(b'keep')
        with pytest.raises(FileExistsError):applications.run_application(workspace,'seven_zip',active_seconds=0,rounds=1)
    assert (workspace.root/'outputs/archive-0.zip').read_bytes()==b'keep'


def test_nonzero_program_exit_is_audited_as_unsuccessful(tmp_path,monkeypatch):
    from monitor.dataset import applications
    workspace=applications.AppWorkspace.create(tmp_path,seed=14)
    def failed(*a,**kw):
        return dict(argv=['test'],returncode=2,timed_out=False,stdout='',stderr='failed',duration_seconds=.01)
    monkeypatch.setattr(applications,'run_command',failed)
    with workspace.locked():
        result=applications.run_application(workspace,'seven_zip',active_seconds=0,rounds=1)
    assert result['success'] is False and result['actions']==0


def test_real_git_activity_stays_in_generated_repository(tmp_path):
    from monitor.dataset.applications import AppWorkspace,prepare_application,run_application
    workspace=AppWorkspace.create(tmp_path,seed=15)
    with workspace.locked():
        prepare_application(workspace,'git_checkout')
        result=run_application(workspace,'git_checkout',active_seconds=0,rounds=1)
    assert result['success'],result
    assert (workspace.root/'working/.git').is_dir()
    assert result['actions']>=2
    assert not (tmp_path/'.git').exists()


def test_unvalidated_browser_runner_is_explicitly_unavailable(tmp_path):
    from monitor.dataset.applications import AppWorkspace,run_application
    workspace=AppWorkspace.create(tmp_path,seed=16)
    with workspace.locked(),pytest.raises(ValueError,match='unavailable'):
        run_application(workspace,'chrome',active_seconds=0,rounds=1)
