import os
from pathlib import Path

def validate_paths(root, spool):
    root, spool = Path(root).resolve(), Path(spool).resolve()
    forbidden = {Path(root.anchor),Path.home().resolve()}
    system_roots = set()
    for key in ('SystemRoot','ProgramFiles','ProgramFiles(x86)','ProgramData'):
        if os.environ.get(key):
            system_roots.add(Path(os.environ[key]).resolve())
    if root in forbidden or any(p == root or p in root.parents for p in system_roots):
        raise ValueError('Choose a specific non-system test/data folder')
    if not root.is_dir():
        raise ValueError('Watched folder must exist')
    if spool == root or root in spool.parents:
        raise ValueError('Agent state must be outside the watched folder')
    return root, spool
