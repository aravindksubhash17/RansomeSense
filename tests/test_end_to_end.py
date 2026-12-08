"""Real loopback HTTP + Windows watcher integration; not a guest-VM test."""
import json
import os
import socket
from threading import Thread, Event as StopEvent
import time
from pathlib import Path
import httpx
import uvicorn

def eventually(check,seconds=16):
    deadline=time.monotonic()+seconds
    while time.monotonic()<deadline:
        value=check()
        if value:return value
        time.sleep(.2)
    raise AssertionError('Timed out waiting for end-to-end result')

def test_real_http_watcher_benign_burst_and_two_agents(tmp_path):
    from monitor.server.config import ServerSettings
    from monitor.server.app import create_app
    from monitor.agent.spool import Spool
    from monitor.agent.collector import Collector
    from monitor.agent.transport import Sender
    from monitor.demo.fixtures import create_demo
    from monitor.demo.runner import run_scenario
    from monitor.contracts import utcnow

    settings=ServerSettings.initialize(tmp_path/'server','integration-test-password')
    app=create_app(settings)
    listener=socket.socket();listener.bind(('127.0.0.1',0))
    url=f'http://127.0.0.1:{listener.getsockname()[1]}'
    server=uvicorn.Server(uvicorn.Config(app,log_level='error',access_log=False))
    thread=Thread(target=server.run,kwargs={'sockets':[listener]},daemon=True);thread.start()
    eventually(lambda:server.started,5)
    resources=[]
    try:
        for endpoint in ['local-agent-a','local-agent-b']:
            root=create_demo(tmp_path/endpoint)
            secret=app.state.store.provision_endpoint(endpoint)
            spool=Spool(tmp_path/(endpoint+'.db'))
            collector=Collector(root,spool.enqueue,spool.increment,sample_report=spool.record_sample,
                                recovery_paths=spool.sampling_issues(),baseline_store=spool)
            sender=Sender(spool,url,endpoint,secret)
            stop=StopEvent();worker=Thread(target=sender.run,args=(stop,),daemon=True)
            collector.start();worker.start()
            resources.append((root,collector,sender,stop,worker))
        with httpx.Client(base_url=url,trust_env=False) as operator:
            assert operator.post('/auth/login',json={'password':'integration-test-password'}).status_code==200
            time.sleep(.3)
            benign=run_scenario(resources[0][0],'benign')
            run_scenario(resources[1][0],'benign')
            eventually(lambda:len(operator.get('/api/events').json()['items'])>=5)
            time.sleep(11)
            assert operator.get('/api/alerts').json()['items']==[]
            # Start early in a window so 60 real renames have headroom for batching.
            while time.time()%10>2:time.sleep(.1)
            begin=time.monotonic()
            burst=run_scenario(resources[0][0],'burst')
            alerts=eventually(lambda:operator.get('/api/alerts').json()['items'])
            latency=time.monotonic()-begin
            assert all(a['endpoint_id']=='local-agent-a' for a in alerts)
            assert max(a['score'] for a in alerts)>=70
            assert latency<=15
            assert all(e['status']=='online' for e in operator.get('/api/endpoints').json()['items'])
            events=operator.get('/api/events?limit=200').json()['items']
            report=dict(environment='Real Windows host watcher + loopback HTTP; two logical agents, not separate VMs',
                recorded_at=utcnow().isoformat(),benign_alerts=0,burst_alerts=len(alerts),burst_max_score=max(a['score'] for a in alerts),
                measured_alert_latency_seconds=round(latency,3),events_observed=len(events),benign_scenario=benign,burst_scenario=burst)
            if os.environ.get('SENTINEL_REPORT'):
                Path(os.environ['SENTINEL_REPORT']).write_text(json.dumps(report,indent=2))
    finally:
        for root,collector,sender,stop,worker in resources:
            collector.stop();stop.set();worker.join(timeout=15)
        server.should_exit=True;thread.join(timeout=10);listener.close()
