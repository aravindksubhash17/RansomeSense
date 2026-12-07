import hashlib
import hmac
import json
from pathlib import Path
import secrets
from uuid import uuid4
from monitor.agent.sampling import no_reparse
from monitor.demo.windows_files import identity

def signature(value,key):
    return hmac.new(bytes.fromhex(key),json.dumps(value,sort_keys=True).encode(),hashlib.sha256).hexdigest()

def create_demo(parent):
    parent=Path(parent).resolve();parent.mkdir(parents=True,exist_ok=True)
    root=parent/('sentinel-demo-'+uuid4().hex[:12]);root.mkdir()
    files=[f'sample-{i:03d}.txt' for i in range(60)]
    for name in files:
        (root/name).write_text('Disposable Sentinel research fixture.\n'*20,encoding='utf-8')
    value={'root':str(root),'files':files,'nonce':secrets.token_hex(16),
           'root_identity':identity(root),'identities':{name:identity(root/name) for name in files}}
    key=secrets.token_hex(32)
    authority=parent/('.'+root.name+'.authority.secret')
    with authority.open('x') as file:json.dump({'key':key,'signature':signature(value,key)},file)
    (root/'.sentinel-demo.json').write_text(json.dumps(value),encoding='utf-8')
    return root

def validate_demo(root):
    root=Path(root).absolute()
    try:
        if not no_reparse(root,root):raise ValueError('Unsafe demo root')
        manifest=root/'.sentinel-demo.json'
        if not no_reparse(manifest,root):raise ValueError('Unsafe manifest')
        value=json.loads(manifest.read_text())
        authority=json.loads((root.parent/('.'+root.name+'.authority.secret')).read_text())
        if not hmac.compare_digest(signature(value,authority['key']),authority['signature']):
            raise ValueError('Demo manifest was edited')
        if value['root']!=str(root) or value['files']!=[f'sample-{i:03d}.txt' for i in range(60)]:
            raise ValueError('Invalid demo manifest')
        return value
    except (OSError,KeyError,TypeError,json.JSONDecodeError):
        raise ValueError('Not a registered disposable demo directory') from None
