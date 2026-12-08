import random
import socket
from threading import Thread
import httpx
from monitor import __version__

class Sender:
    def __init__(self,spool,url,endpoint_id,secret,client=None):
        self.spool,self.url,self.endpoint_id=spool,url.rstrip('/'),endpoint_id
        self.headers={'Authorization':'Bearer '+secret}
        self.client=client or httpx.Client(timeout=5,follow_redirects=False,trust_env=False)
        self.owns_client=client is None
        self.retry_delay=1
        self.delivery_status='connected'

    def flush(self):
        rows=self.spool.peek()
        if not rows:
            return True
        try:
            response=self.client.post(self.url+'/api/events',headers=self.headers,
                json={'endpoint_id':self.endpoint_id,'events':[e.model_dump(mode='json') for e in rows]})
            if response.status_code==200:
                result=response.json()
                if result.get('accepted',0)+result.get('duplicates',0)!=len(rows):
                    raise ValueError('Incomplete acknowledgement')
                self.spool.ack([e.event_id for e in rows])
                self.retry_delay=1
                self.delivery_status='connected'
                return True
            if 400<=response.status_code<500:
                self.retry_delay=30
                self.delivery_status=f'rejected_{response.status_code}'
                return False
            self.delivery_status='server_unavailable'
        except (httpx.HTTPError,ValueError):
            self.delivery_status='disconnected'
        self.retry_delay=min(30,self.retry_delay*2)
        return False

    def heartbeat(self):
        stats=self.spool.stats()
        health=dict(endpoint_id=self.endpoint_id,hostname=socket.gethostname(),agent_version=__version__,**stats,
                    degraded=bool(stats['dropped_events'] or stats['active_sampling_errors'] or self.delivery_status!='connected'
                                  or stats['baseline_status'] in {'warming_up','partial','interrupted'}),
                    delivery_status=self.delivery_status)
        try:
            return self.client.post(self.url+'/api/heartbeat',headers=self.headers,json=health).status_code==200
        except httpx.HTTPError:
            return False

    def run(self,stop):
        def health_loop():
            while not stop.is_set():
                self.heartbeat()
                stop.wait(10)
        thread=Thread(target=health_loop,daemon=True)
        thread.start()
        try:
            while not stop.is_set():
                ok=self.flush()
                stop.wait(2 if ok else min(30,self.retry_delay+random.uniform(0,.5)))
            self.flush()
        finally:
            thread.join(timeout=6)
            if self.owns_client:
                self.client.close()
