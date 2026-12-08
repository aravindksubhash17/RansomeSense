from pathlib import Path
from queue import Queue, Empty, Full
from threading import Thread, Event as StopEvent
from uuid import uuid4
import heapq
from itertools import count
import time
from watchdog.events import FileSystemEventHandler
from monitor.contracts import Event, utcnow
from monitor.agent.sampling import sample_file, safe_relative
from monitor.agent.baselines import Baseline, Baselines
from monitor.agent.scan import scan_files
from monitor.agent.paths import path_key, at_or_below
from monitor.agent.observer import create_observer

class Collector(FileSystemEventHandler):
    RETRY_DELAYS = (.1, .25, .5)
    MAX_PENDING_SAMPLES = 1000

    def __init__(self, root, emit, report=None, *, sample_report=None, recovery_paths=(), baseline_store=None):
        self.root = Path(root).resolve()
        self.emit, self.report = emit, report or (lambda name: None)
        self.sample_report = sample_report or (lambda path, status: None)
        self.recovery_paths = iter(recovery_paths)
        self.pending_samples = []
        self.sequence = count()
        self.observation_sequence = count()
        self.queue = Queue(maxsize=1000)
        self.baselines = Baselines(self.root, baseline_store)
        self.baseline_scan_complete = StopEvent()
        self.scan = None
        self.scan_ticks = 0
        self.retry_ticks = 0
        self.collection_errors = self.dropped_events = 0
        self.stopping = StopEvent()
        self.observer = None

    def on_any_event(self, event):
        if (event.event_type not in {'created','modified','deleted','moved'}
                or event.is_directory and event.event_type not in {'deleted','moved'}):
            return
        try:
            self.queue.put_nowait((event,utcnow(),next(self.observation_sequence)))
        except Full:
            self.dropped_events += 1
            self.report('dropped_events')

    def process(self, event, observed_at=None):
        self._process(event, observed_at or utcnow(), 0, next(self.observation_sequence))

    def _defer(self, event, observed_at, attempt, recovery_path=None, order=None):
        if (self.stopping.is_set() or attempt >= len(self.RETRY_DELAYS)
                or len(self.pending_samples) >= self.MAX_PENDING_SAMPLES):
            return False
        heapq.heappush(self.pending_samples, (time.monotonic()+self.RETRY_DELAYS[attempt],
                       next(self.sequence), event, observed_at, attempt+1, recovery_path, order))
        return True

    def _process(self, event, observed_at, attempt, order):
        if event.event_type not in {'created','modified','deleted','moved'}:
            return
        source = safe_relative(self.root,Path(event.src_path))
        dest = safe_relative(self.root,Path(event.dest_path)) if event.event_type == 'moved' else None
        if not source and not dest:
            return
        path = dest or source
        if attempt == 0 and event.event_type in {'deleted', 'moved'}:
            if source:
                self._cancel_samples(source)
                self.baselines.discard(source)
                self.sample_report(source, 'removed')
            if dest and (not source or path_key(dest) != path_key(source)):
                self._cancel_samples(dest)
                self.sample_report(dest, 'removed')
            self.baselines.discard(path)
        if event.is_directory:
            return
        entropy = delta = size = None
        status = 'not_sampled'
        if event.event_type != 'deleted':
            # For outbound moves there is no in-root file left to sample.
            if event.event_type != 'moved' or dest:
                sample = sample_file(self.root,path)
                entropy,size,status = sample.entropy,sample.size,sample.status
                if status != 'ok' and attempt == 0:
                    self.collection_errors += 1
                    self.report('collection_errors')
                self.sample_report(path, status)
                if status == 'unavailable' and self._defer(event, observed_at, attempt, order=order):
                    return
        if entropy is not None and sample.fingerprint is not None:
            before = self.baselines.get(path)
            # A delayed retry must not overwrite a newer observation's baseline.
            if before is None or before.order < order:
                if before and before.fingerprint.identity == sample.fingerprint.identity:
                    delta = entropy-before.entropy
                self.baselines.put(path, Baseline(entropy, observed_at, sample.fingerprint, order))
        try:
            result = Event(event_id=uuid4(),observed_at=observed_at or utcnow(),kind=event.event_type,
                           path=source,dest_path=dest,boundary_move=event.event_type=='moved' and not(source and dest),
                           extension=Path(path).suffix[:128],size=size,entropy=entropy,entropy_delta=delta,sample_status=status)
            self.emit(result)
        except (ValueError,OSError):
            self._record_loss()

    def _record_loss(self):
        self.collection_errors += 1
        self.dropped_events += 1
        self.report('collection_errors')
        self.report('dropped_events')

    def _cancel_samples(self, path):
        remaining = []
        for pending in self.pending_samples:
            _, _, event, observed_at, _, recovery_path, _ = pending
            pending_path = recovery_path
            if event is not None:
                location = event.dest_path if event.event_type == 'moved' else event.src_path
                pending_path = safe_relative(self.root, Path(location))
            if pending_path and at_or_below(pending_path, path):
                if event is not None:
                    self._persist_unsampled(event, observed_at, 'superseded')
            else:
                remaining.append(pending)
        self.pending_samples = remaining
        heapq.heapify(self.pending_samples)

    def _recover(self, path, attempt, initial_scan=False):
        sample = sample_file(self.root, path)
        if sample.status == 'unavailable':
            try:
                (self.root/path).lstat()
            except FileNotFoundError:
                self.sample_report(path, 'removed')
                self.baselines.discard(path)
                return
            except OSError:
                pass
        self.sample_report(path, sample.status)
        if initial_scan and sample.status != 'ok':
            self.collection_errors += 1
            self.report('collection_errors')
        if sample.status == 'ok' and self.baselines.get(path) is None:
            previous = self.baselines.prior(path)
            reused = bool(previous and previous.fingerprint == sample.fingerprint)
            self.baselines.put(path, Baseline(previous.entropy if reused else sample.entropy,
                                              utcnow(), sample.fingerprint, next(self.observation_sequence)))
            self.baselines.progress(reused=int(reused))
        if sample.status == 'unavailable':
            self._defer(None, None, attempt, path)

    def _scan_error(self):
        self.baselines.progress(errors=1)
        self.collection_errors += 1
        self.report('collection_errors')

    def _scan_step(self):
        if self.scan is None:
            return
        try:
            path = next(self.scan)
        except StopIteration:
            self.scan = None
            self.baselines.finish()
            self.baseline_scan_complete.set()
            return
        if path:
            self.baselines.progress(scanned=1)
            # A notification or recovery may already have covered this file.
            if self.baselines.get(path) is None:
                self._recover(path, 0, initial_scan=True)

    def _work(self):
        while not self.stopping.is_set() or not self.queue.empty() or self.pending_samples:
            self.retry_ticks += 1
            if not self.stopping.is_set():
                self._fill_recovery()
                # Scan on idle turns, or once per 16 busy turns, without starving notifications.
                self.scan_ticks += 1
                if self.queue.empty() or self.scan_ticks >= 16:
                    self.scan_ticks = 0
                    try:
                        self._scan_step()
                    except Exception:
                        self._scan_error()
                        if self.scan is not None:
                            self.scan.close()
                            self.scan = None
                        self.baselines.finish(interrupted=True)
                        self.baseline_scan_complete.set()
            if self.pending_samples and (self.stopping.is_set() or self.queue.empty() or self.retry_ticks >= 16) and (self.stopping.is_set()
                                         or self.pending_samples[0][0] <= time.monotonic()):
                self.retry_ticks = 0
                _, _, event, observed_at, attempt, recovery_path, order = heapq.heappop(self.pending_samples)
                try:
                    if event is None:
                        if not self.stopping.is_set():
                            self._recover(recovery_path, attempt)
                    elif self.stopping.is_set():
                        self._persist_unsampled(event, observed_at)
                    else:
                        self._process(event, observed_at, attempt, order)
                except Exception:
                    self._record_loss()
                continue
            timeout = 0 if self.scan is not None else .1
            if self.pending_samples:
                timeout = min(timeout, max(0, self.pending_samples[0][0]-time.monotonic()))
            try:
                event, observed_at, order = self.queue.get(timeout=timeout)
            except Empty:
                continue
            try:
                if self.stopping.is_set():
                    # Shutdown persists metadata without waiting for slow file sampling.
                    self._persist_unsampled(event,observed_at)
                    continue
                self._process(event,observed_at,0,order)
            except Exception:
                self._record_loss()
            finally:
                self.queue.task_done()
        if self.scan is not None:
            self.scan.close()
            self.scan = None
            self.baselines.finish(interrupted=True)

    def _fill_recovery(self):
        while self.recovery_paths is not None and len(self.pending_samples) < self.MAX_PENDING_SAMPLES:
            try:
                path = next(self.recovery_paths)
            except StopIteration:
                self.recovery_paths = None
                break
            heapq.heappush(self.pending_samples, (time.monotonic(), next(self.sequence),
                           None, None, 0, path, None))

    def _persist_unsampled(self,event,observed_at,status='shutdown_unsampled'):
        if event.is_directory:
            self._process(event, observed_at, 0, next(self.observation_sequence))
            return
        source=safe_relative(self.root,Path(event.src_path))
        dest=safe_relative(self.root,Path(event.dest_path)) if event.event_type=='moved' else None
        if source or dest:
            try:
                self.emit(Event(event_id=uuid4(),observed_at=observed_at,kind=event.event_type,path=source,dest_path=dest,
                                boundary_move=event.event_type=='moved' and not(source and dest),sample_status=status))
            except (ValueError,OSError):
                self.report('dropped_events')

    def start(self):
        self.observer = create_observer()
        self.observer.schedule(self,str(self.root),recursive=True)
        self.observer.start()
        self.scan = scan_files(self.root, self._scan_error)
        self.worker = Thread(target=self._work,daemon=True)
        self.worker.start()

    def stop(self):
        if self.observer:
            self.observer.stop()
            self.observer.join(timeout=5)
        self.stopping.set()
        if hasattr(self,'worker'):
            self.worker.join()
        else:
            self._work()
