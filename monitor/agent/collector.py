from collections import OrderedDict
from pathlib import Path
from queue import Queue, Empty, Full
from threading import Thread, Event as StopEvent
from uuid import uuid4
from watchdog.events import FileSystemEventHandler
from watchdog.observers import Observer
from monitor.contracts import Event, utcnow
from monitor.agent.sampling import sample_file, safe_relative

class Collector(FileSystemEventHandler):
    def __init__(self, root, emit, report=None):
        self.root = Path(root).resolve()
        self.emit, self.report = emit, report or (lambda name: None)
        self.queue = Queue(maxsize=1000)
        self.baselines = OrderedDict()
        self.collection_errors = self.dropped_events = 0
        self.stopping = StopEvent()
        self.observer = None

    def on_any_event(self, event):
        if event.is_directory or event.event_type not in {'created','modified','deleted','moved'}:
            return
        try:
            self.queue.put_nowait((event,utcnow()))
        except Full:
            self.dropped_events += 1
            self.report('dropped_events')

    def process(self, event, observed_at=None):
        if event.is_directory or event.event_type not in {'created','modified','deleted','moved'}:
            return
        source = safe_relative(self.root,Path(event.src_path))
        dest = safe_relative(self.root,Path(event.dest_path)) if event.event_type == 'moved' else None
        if not source and not dest:
            return
        path = dest or source
        entropy = delta = size = None
        status = 'not_sampled'
        if event.event_type != 'deleted':
            # For outbound moves there is no in-root file left to sample.
            if event.event_type != 'moved' or dest:
                sample = sample_file(self.root,path)
                entropy,size,status = sample.entropy,sample.size,sample.status
                if status != 'ok':
                    self.collection_errors += 1
                    self.report('collection_errors')
        key = path.casefold()
        if event.event_type in {'deleted','moved'}:
            if source:
                self.baselines.pop(source.casefold(),None)
            self.baselines.pop(key,None)
        if entropy is not None:
            before = self.baselines.pop(key,None)
            delta = entropy-before if before is not None else None
            self.baselines[key]=entropy
            if len(self.baselines)>4096:
                self.baselines.popitem(last=False)
        try:
            result = Event(event_id=uuid4(),observed_at=observed_at or utcnow(),kind=event.event_type,
                           path=source,dest_path=dest,boundary_move=event.event_type=='moved' and not(source and dest),
                           extension=Path(path).suffix[:128],size=size,entropy=entropy,entropy_delta=delta,sample_status=status)
            self.emit(result)
        except (ValueError,OSError):
            self.collection_errors += 1
            self.report('collection_errors')

    def _work(self):
        while not self.stopping.is_set() or not self.queue.empty():
            try:
                event, observed_at = self.queue.get(timeout=.1)
            except Empty:
                continue
            try:
                if self.stopping.is_set():
                    # Shutdown persists metadata without waiting for slow file sampling.
                    self._persist_unsampled(event,observed_at)
                    continue
                self.process(event,observed_at)
            except Exception:
                self.collection_errors += 1
                self.report('collection_errors')
            finally:
                self.queue.task_done()

    def _persist_unsampled(self,event,observed_at):
        source=safe_relative(self.root,Path(event.src_path))
        dest=safe_relative(self.root,Path(event.dest_path)) if event.event_type=='moved' else None
        if source or dest:
            try:
                self.emit(Event(event_id=uuid4(),observed_at=observed_at,kind=event.event_type,path=source,dest_path=dest,
                                boundary_move=event.event_type=='moved' and not(source and dest),sample_status='shutdown_unsampled'))
            except (ValueError,OSError):
                self.report('dropped_events')

    def start(self):
        self.worker = Thread(target=self._work,daemon=True)
        self.worker.start()
        self.observer = Observer()
        self.observer.schedule(self,str(self.root),recursive=True)
        self.observer.start()

    def stop(self):
        if self.observer:
            self.observer.stop()
            self.observer.join(timeout=5)
        self.stopping.set()
        if hasattr(self,'worker'):
            self.worker.join()
        else:
            self._work()
