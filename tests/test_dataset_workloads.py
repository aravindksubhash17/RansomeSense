import os
from contextlib import contextmanager
from pathlib import Path

import pytest


def test_fixture_root_is_pinned_before_child_directory_creation(tmp_path,monkeypatch):
    from monitor.dataset import workloads
    original_pin=workloads.pin_directory;original_mkdir=Path.mkdir;pinned=set()
    @contextmanager
    def tracked_pin(path,expected):
        with original_pin(path,expected):
            pinned.add(path)
            try:yield
            finally:pinned.discard(path)
    def guarded_mkdir(path,*a,**kw):
        if path.name in {f'set-{i}' for i in range(4)}:
            assert path.parent in pinned,'child directory created before root pin'
        return original_mkdir(path,*a,**kw)
    monkeypatch.setattr(workloads,'pin_directory',tracked_pin)
    monkeypatch.setattr(Path,'mkdir',guarded_mkdir)
    fixture=workloads.Fixture.create(tmp_path,seed=21,count=8)
    assert len(fixture.originals)==8


def test_guarded_fixture_operations_and_path_escape(tmp_path):
    from monitor.dataset.workloads import Fixture
    fixture=Fixture.create(tmp_path,seed=1,count=8)
    key=fixture.originals[0]
    with fixture.locked():
        before=fixture.read(key)
        fixture.overwrite(key,b'changed')
        assert fixture.read(key).startswith(b'changed')
        fixture.create_file('set-0/copy.bin',before)
        fixture.rename('set-0/copy.bin','set-1/renamed.bin')
        fixture.delete('set-1/renamed.bin')
        assert not (fixture.root/'set-1/renamed.bin').exists()
        for bad in ('../outside.txt','C:/outside.txt','set-0/../../outside.txt'):
            with pytest.raises(ValueError):fixture.create_file(bad,b'no')
    assert not (tmp_path/'outside.txt').exists()
    with pytest.raises(ValueError,match='locked'):
        fixture.overwrite(key,b'no')


def test_replaced_fixture_and_occupied_destination_are_preserved(tmp_path):
    from monitor.dataset.workloads import Fixture
    fixture=Fixture.create(tmp_path,seed=2,count=8)
    name=fixture.originals[0];path=fixture.root/name
    path.rename(path.with_suffix('.saved'))
    path.write_bytes(b'unrelated replacement')
    with fixture.locked():
        with pytest.raises(ValueError):fixture.overwrite(name,b'wrong')
        occupied=fixture.root/'set-0/occupied.bin';occupied.write_bytes(b'keep')
        with pytest.raises((ValueError,FileExistsError)):
            fixture.create_file('set-0/occupied.bin',b'wrong')
    assert path.read_bytes()==b'unrelated replacement'
    assert occupied.read_bytes()==b'keep'


def test_hard_linked_fixture_is_refused(tmp_path):
    from monitor.dataset.workloads import Fixture
    fixture=Fixture.create(tmp_path,seed=3,count=8)
    name=fixture.originals[0];path=fixture.root/name
    try:
        os.link(path,tmp_path/'linked.txt')
    except PermissionError:
        pytest.skip('Host sandbox denies hard-link creation')
    with fixture.locked(),pytest.raises(ValueError):fixture.overwrite(name,b'wrong')


def test_handle_identity_guard_rejects_multiple_links(tmp_path,monkeypatch):
    from types import SimpleNamespace
    from monitor.dataset.workloads import Fixture
    fixture=Fixture.create(tmp_path,seed=3,count=8)
    real_stat=os.fstat
    def linked_stat(fd):
        info=real_stat(fd)
        return SimpleNamespace(st_dev=info.st_dev,st_ino=info.st_ino,st_nlink=2)
    with fixture.locked(),monkeypatch.context() as patch:
        patch.setattr(os,'fstat',linked_stat)
        with pytest.raises(ValueError):fixture.overwrite(fixture.originals[0],b'wrong')


def test_scenarios_are_explicit_and_unknown_scenario_does_nothing(tmp_path):
    from monitor.dataset.workloads import Fixture, run_workload
    fixture=Fixture.create(tmp_path,seed=4,count=8)
    before={p:p.read_bytes() for p in fixture.root.rglob('*.txt')}
    with fixture.locked(),pytest.raises(ValueError,match='scenario'):
        run_workload(fixture,'malware',seed=4,pace=0)
    assert all(p.read_bytes()==value for p,value in before.items())


@pytest.mark.parametrize('scenario',['document_edits','bulk_copy','bulk_rename','archive_creation',
                                    'backup_overwrite','cache_churn','random_overwrite','overwrite_rename',
                                    'delete_recreate','partial_overwrite'])
def test_each_workload_runs_only_on_owned_files(tmp_path,scenario):
    from monitor.dataset.workloads import Fixture,run_workload
    fixture=Fixture.create(tmp_path,seed=5,count=8)
    with fixture.locked():
        result=run_workload(fixture,scenario,seed=5,pace=0)
    assert result['operations']>0 and result['scenario']==scenario
    assert result['real_malware'] is False
