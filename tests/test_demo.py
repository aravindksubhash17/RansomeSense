import json
import pytest

def test_fixture_scenarios_and_safety(tmp_path):
    from monitor.demo.fixtures import create_demo
    from monitor.demo.runner import run_scenario
    root=create_demo(tmp_path)
    assert len(list(root.glob('*.txt')))==60
    benign=run_scenario(root,'benign')
    assert benign['operations']==5
    burst=run_scenario(root,'burst')
    assert burst['operations']==60 and len(list(root.glob('*.demo')))==60
    with pytest.raises(ValueError):
        run_scenario(tmp_path,'burst')
    root2=create_demo(tmp_path)
    manifest=root2/'.sentinel-demo.json'
    value=json.loads(manifest.read_text()); value['files'][0]='../outside.txt'; manifest.write_text(json.dumps(value))
    with pytest.raises(ValueError):
        run_scenario(root2,'burst')

def test_fixture_refuses_existing_destination(tmp_path):
    from monitor.demo.fixtures import create_demo
    from monitor.demo.runner import run_scenario
    root=create_demo(tmp_path)
    (root/'sample-000.demo').write_text('unrelated')
    with pytest.raises(ValueError):
        run_scenario(root,'burst')
    assert (root/'sample-000.demo').read_text()=='unrelated'

def test_replaced_regular_fixture_refused(tmp_path):
    from monitor.demo.fixtures import create_demo
    from monitor.demo.runner import run_scenario
    root=create_demo(tmp_path)
    original=root/'sample-000.txt'
    original.rename(root/'original.saved')
    original.write_text('unrelated file')
    with pytest.raises(ValueError):
        run_scenario(root,'benign')
    assert original.read_text()=='unrelated file'

def test_root_substitution_during_run_cannot_touch_unrelated_files(tmp_path,monkeypatch):
    from monitor.demo.fixtures import create_demo
    from monitor.demo import runner
    root=create_demo(tmp_path)
    replacement=tmp_path/'replacement';replacement.mkdir()
    for i in range(60):(replacement/f'sample-{i:03d}.txt').write_text('unrelated')
    attempted=False
    def swap():
        nonlocal attempted
        if not attempted:
            attempted=True
            try:
                root.rename(tmp_path/'saved')
                replacement.rename(root)
            except OSError:
                raise ValueError('OS prevented directory substitution')
        from monitor.contracts import utcnow
        return utcnow()
    monkeypatch.setattr(runner,'utcnow',swap)
    with pytest.raises(ValueError):
        runner.run_scenario(root,'burst')
    target=replacement if replacement.exists() else root
    assert len(list(target.glob('*.txt')))==60


def test_demo_waits_for_transient_collector_reader_without_weakening_guard(tmp_path,monkeypatch):
    from contextlib import contextmanager
    from threading import Event,Thread
    import time
    from monitor.demo.fixtures import create_demo
    from monitor.demo import runner
    root=create_demo(tmp_path);reader=(root/'sample-000.txt').open('rb',buffering=0)
    attempted=Event();original=runner.pin_file;attempts=[]
    @contextmanager
    def tracked(path,expected):
        if path.name=='sample-000.txt':attempts.append(path);attempted.set()
        with original(path,expected) as stream:yield stream
    def release():
        if attempted.wait(5):time.sleep(.1)
        reader.close()
    monkeypatch.setattr(runner,'pin_file',tracked)
    worker=Thread(target=release);worker.start()
    try:
        result=runner.run_scenario(root,'benign')
        assert result['operations']==5 and len(attempts)>=2
        assert (root/'sample-000.txt').read_text().startswith('Ordinary document edit.')
    finally:
        attempted.set();worker.join(timeout=6);reader.close()


def test_demo_persistent_sharing_lock_fails_without_mutating_files(tmp_path):
    import time
    from monitor.demo.fixtures import create_demo
    from monitor.demo.runner import run_scenario
    root=create_demo(tmp_path);path=root/'sample-000.txt';before=path.read_bytes()
    started=time.monotonic()
    with path.open('rb',buffering=0):
        with pytest.raises(OSError) as error:run_scenario(root,'benign')
    assert error.value.winerror in (32,33)
    assert time.monotonic()-started<5
    assert path.read_bytes()==before


def test_demo_replaced_file_during_lock_retry_is_not_modified(tmp_path,monkeypatch):
    from monitor.demo.fixtures import create_demo
    from monitor.demo import runner
    root=create_demo(tmp_path);path=root/'sample-000.txt';reader=path.open('rb',buffering=0)
    def replace_after_lock(delay):
        reader.close();path.rename(root/'original.saved');path.write_text('unrelated replacement')
    monkeypatch.setattr(runner.time,'sleep',replace_after_lock)
    try:
        with pytest.raises(ValueError,match='identity'):runner.run_scenario(root,'benign')
        assert path.read_text()=='unrelated replacement'
    finally:reader.close()
