import argparse
from contextlib import contextmanager
import json
import os
from pathlib import Path
import signal
from threading import Event,Thread
import tomllib
from urllib.parse import urlparse
from monitor.agent.config import validate_paths
from monitor.agent.collector import Collector
from monitor.agent.spool import Spool
from monitor.agent.transport import Sender

def load_agent(config):
    config=Path(config).resolve()
    values=tomllib.loads(config.read_text())
    root,state=validate_paths(config.parent/values['root'],config.parent/values['state'])
    credentials=json.loads((config.parent/values['credential_file']).read_text())
    url=urlparse(credentials['server_url'])
    if url.scheme not in {'http','https'} or not url.hostname or url.username or url.password or url.query or url.fragment or url.path not in {'','/'}:
        raise ValueError('Invalid server origin')
    if url.scheme=='http' and url.hostname not in {'localhost','127.0.0.1','::1'} and not values.get('allow_isolated_http',False):
        raise ValueError('Remote HTTP requires explicit allow_isolated_http for an isolated test network')
    state.mkdir(parents=True,exist_ok=True)
    identity=state/'identity.json'
    expected={'endpoint_id':credentials['endpoint_id'],'root':str(root)}
    if identity.exists():
        if json.loads(identity.read_text())!=expected:
            raise ValueError('This state directory belongs to a different endpoint or watched root')
    else:
        with identity.open('x') as file:json.dump(expected,file)
    return dict(root=root,state=state,**credentials)

@contextmanager
def instance_lock(state):
    file=(state/'agent.lock').open('a+b')
    file.seek(0);file.write(b'0');file.flush();file.seek(0)
    try:
        if os.name=='nt':
            import msvcrt
            msvcrt.locking(file.fileno(),msvcrt.LK_NBLCK,1)
        else:
            import fcntl
            fcntl.flock(file,fcntl.LOCK_EX|fcntl.LOCK_NB)
        yield
    finally:
        file.close()

def main():
    parser=argparse.ArgumentParser(description='Sentinel read-only folder agent')
    parser.add_argument('--config',type=Path,required=True)
    args=parser.parse_args()
    values=load_agent(args.config)
    with instance_lock(values['state']):
        spool=Spool(values['state']/'spool.db')
        collector=Collector(values['root'],spool.enqueue,spool.increment,
                            sample_report=spool.record_sample,recovery_paths=spool.sampling_issues(),baseline_store=spool)
        sender=Sender(spool,values['server_url'],values['endpoint_id'],values['secret'])
        requested,stop=Event(),Event()
        signal.signal(signal.SIGINT,lambda *_:requested.set())
        if hasattr(signal,'SIGTERM'):signal.signal(signal.SIGTERM,lambda *_:requested.set())
        thread=Thread(target=sender.run,args=(stop,),daemon=True)
        collector.start();thread.start()
        print('Monitoring selected folder. Relative filenames and sampled entropy are sent; file contents are not.')
        try:
            requested.wait()
        finally:
            collector.stop()
            stop.set();thread.join(timeout=15)
            print('Stopped. Unsent queued events remain on disk.')

if __name__=='__main__':
    main()
