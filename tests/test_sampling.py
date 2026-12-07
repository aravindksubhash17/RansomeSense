import os
import pytest

def test_entropy_limit_and_missing(tmp_path):
    from monitor.agent.sampling import sample_file
    (tmp_path/'empty').write_bytes(b'')
    assert sample_file(tmp_path,'empty').entropy == 0
    (tmp_path/'uniform').write_bytes(bytes(range(256))*256 + b'x'*65536)
    r = sample_file(tmp_path,'uniform')
    assert r.entropy == 8 and r.bytes_read == 65536 and r.size == 131072
    assert sample_file(tmp_path,'gone').entropy is None
    assert sample_file(tmp_path,'../outside').status == 'unsafe_path'

def test_junction_escape(tmp_path):
    from monitor.agent.sampling import sample_file
    import subprocess
    if os.name != 'nt':
        pytest.skip('Windows junction test')
    root = tmp_path/'root'; root.mkdir()
    external = tmp_path/'outside'; external.mkdir()
    (external/'secret').write_bytes(b'private')
    # PowerShell creates a recoverable test junction, never touching external user paths.
    result = subprocess.run(['powershell','-NoProfile','-Command',
        'New-Item -ItemType Junction -Path $args[0] -Target $args[1] | Out-Null',
        str(root/'link'),str(external)],capture_output=True)
    # Use native cmd mklink only for creation if PowerShell argument binding differs.
    if not (root/'link').exists():
        result = subprocess.run(['cmd','/c','mklink','/J',str(root/'link'),str(external)],capture_output=True,text=True)
        if result.returncode and 'Access is denied' in result.stderr:
            pytest.skip('Sandbox denies junction creation; must rerun in Windows VM')
        assert result.returncode == 0, result.stderr
    try:
        assert sample_file(root,'link/secret').status == 'unsafe_path'
    finally:
        os.rmdir(root/'link')

def test_config_rejects_broad_roots_and_nested_spool(tmp_path):
    from monitor.agent.config import validate_paths
    from pathlib import Path
    with pytest.raises(ValueError):
        validate_paths(Path.home(),tmp_path/'spool')
    with pytest.raises(ValueError):
        validate_paths(tmp_path,tmp_path/'spool')

def test_opened_handle_outside_root_never_read(tmp_path, monkeypatch):
    from monitor.agent import sampling
    (tmp_path/'inside').write_bytes(b'contents')
    monkeypatch.setattr(sampling,'final_handle_path',lambda f: tmp_path.parent/'outside')
    result = sampling.sample_file(tmp_path,'inside')
    assert result.status == 'unsafe_path' and result.bytes_read == 0
