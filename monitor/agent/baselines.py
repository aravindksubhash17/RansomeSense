"""Session-validated baselines with bounded memory and optional SQLite backing."""
from collections import OrderedDict
from dataclasses import asdict, dataclass
from datetime import datetime
import json
from uuid import uuid4

from monitor.agent.sampling import Fingerprint
from monitor.agent.paths import path_key, at_or_below


@dataclass(frozen=True)
class Baseline:
    entropy: float
    observed_at: datetime
    fingerprint: Fingerprint
    order: int = 0

    def serialize(self):
        return json.dumps(dict(entropy=self.entropy, observed_at=self.observed_at.isoformat(),
                               fingerprint=asdict(self.fingerprint), order=self.order))

    @classmethod
    def deserialize(cls, payload):
        value = json.loads(payload)
        result = cls(value['entropy'], datetime.fromisoformat(value['observed_at']),
                     Fingerprint(**value['fingerprint']), value.get('order', 0))
        if not 0 <= result.entropy <= 8 or result.observed_at.utcoffset() is None:
            raise ValueError('Invalid persisted baseline')
        return result


class Baselines:
    MAX_MEMORY = 4096

    def __init__(self, root, spool=None):
        self.root_key = path_key(root)
        self.spool = spool
        self.generation = uuid4().hex
        self.memory = OrderedDict()
        if self.spool:
            with self.spool.connection() as db:
                db.execute("UPDATE baseline_scan SET root_key=?,generation=?,status='warming_up',scanned=0,reused=0,errors=0 WHERE id=1",
                           (self.root_key,self.generation))

    def _remember(self, key, baseline):
        self.memory.pop(key, None)
        self.memory[key] = baseline
        if len(self.memory) > self.MAX_MEMORY:
            self.memory.popitem(last=False)

    def _read(self, path, current):
        if not self.spool:
            return None
        with self.spool.connection() as db:
            query = 'SELECT payload FROM baselines WHERE root_key=? AND path_key=?'
            args = (self.root_key,path_key(path))
            if current:
                query += ' AND generation=?'
                args += (self.generation,)
            row = db.execute(query,args).fetchone()
        if row:
            try:
                return Baseline.deserialize(row[0])
            except (ValueError,KeyError,TypeError):
                # An invalid record is never a reason to trust stale evidence.
                self.discard(path)
        return None

    def get(self, path):
        key = path_key(path)
        baseline = self.memory.get(key) or self._read(path, current=True)
        if baseline:
            self._remember(key, baseline)
        return baseline

    def prior(self, path):
        return self._read(path, current=False)

    def put(self, path, baseline):
        key = path_key(path)
        if self.spool:
            with self.spool.connection() as db:
                db.execute('INSERT INTO baselines(root_key,path_key,generation,payload) VALUES(?,?,?,?) '
                           'ON CONFLICT(root_key,path_key) DO UPDATE SET generation=excluded.generation,payload=excluded.payload',
                           (self.root_key,key,self.generation,baseline.serialize()))
        self._remember(key, baseline)

    def discard(self, path):
        key = path_key(path)
        for cached in list(self.memory):
            if at_or_below(cached, key):
                self.memory.pop(cached, None)
        if self.spool:
            with self.spool.connection() as db:
                prefix = key.rstrip('/') + '/'
                db.execute('DELETE FROM baselines WHERE root_key=? AND (path_key=? OR substr(path_key,1,?)=?)',
                           (self.root_key,key,len(prefix),prefix))

    def progress(self, *, scanned=0, reused=0, errors=0):
        if self.spool:
            with self.spool.connection() as db:
                db.execute('UPDATE baseline_scan SET scanned=scanned+?,reused=reused+?,errors=errors+? WHERE id=1 AND generation=?',
                           (scanned,reused,errors,self.generation))

    def finish(self, interrupted=False):
        if self.spool:
            with self.spool.connection() as db:
                if not interrupted:
                    db.execute('DELETE FROM baselines WHERE root_key=? AND generation<>?',
                               (self.root_key,self.generation))
                db.execute('UPDATE baseline_scan SET status=? WHERE id=1 AND generation=?',
                           ('interrupted' if interrupted else 'ready',self.generation))
