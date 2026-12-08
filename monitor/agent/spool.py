from contextlib import contextmanager
import sqlite3
from monitor.contracts import Event
from monitor.agent.paths import path_key

class Spool:
    def __init__(self,path):
        self.path=path
        with self.connection() as db:
            db.executescript('''PRAGMA journal_mode=WAL;
                CREATE TABLE IF NOT EXISTS pending(seq INTEGER PRIMARY KEY AUTOINCREMENT,event_id TEXT UNIQUE NOT NULL,payload TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS counters(name TEXT PRIMARY KEY,value INTEGER NOT NULL);
                CREATE TABLE IF NOT EXISTS sampling_issues(path_key TEXT PRIMARY KEY,path TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS baselines(
                    root_key TEXT NOT NULL,path_key TEXT NOT NULL,generation TEXT NOT NULL,payload TEXT NOT NULL,
                    PRIMARY KEY(root_key,path_key));
                CREATE INDEX IF NOT EXISTS baseline_generation ON baselines(root_key,generation);
                CREATE TABLE IF NOT EXISTS baseline_scan(
                    id INTEGER PRIMARY KEY CHECK(id=1),root_key TEXT,generation TEXT,
                    status TEXT NOT NULL,scanned INTEGER NOT NULL,reused INTEGER NOT NULL,errors INTEGER NOT NULL);
                INSERT OR IGNORE INTO baseline_scan VALUES(1,NULL,NULL,'unknown',0,0,0);
                INSERT OR IGNORE INTO counters VALUES ('dropped_events',0),('collection_errors',0),('recovered_samples',0);''')
            db.execute('BEGIN IMMEDIATE')
            if db.execute('PRAGMA user_version').fetchone()[0] < 1:
                # Recover each saved spelling from legacy Unicode-casefold keys.
                db.execute('CREATE TEMP TABLE normalized_issues(path_key TEXT PRIMARY KEY,path TEXT NOT NULL)')
                cursor = db.execute('SELECT path FROM sampling_issues')
                while rows := cursor.fetchmany(1000):
                    db.executemany('INSERT OR IGNORE INTO normalized_issues VALUES(?,?)',
                                   [(path_key(row[0]),row[0]) for row in rows])
                db.execute('DELETE FROM sampling_issues')
                db.execute('INSERT INTO sampling_issues SELECT * FROM normalized_issues')
                db.execute('PRAGMA user_version=1')

    @contextmanager
    def connection(self):
        db=sqlite3.connect(self.path,timeout=10)
        try:
            with db:
                yield db
        finally:
            db.close()

    def enqueue(self,event):
        with self.connection() as db:
            db.execute('BEGIN IMMEDIATE')
            if db.execute('SELECT COUNT(*) FROM pending').fetchone()[0]>=10000:
                db.execute("UPDATE counters SET value=value+1 WHERE name='dropped_events'")
                return False
            db.execute('INSERT OR IGNORE INTO pending(event_id,payload) VALUES (?,?)',(str(event.event_id),event.model_dump_json()))
            return True

    def peek(self,limit=100):
        with self.connection() as db:
            return [Event.model_validate_json(r[0]) for r in db.execute('SELECT payload FROM pending ORDER BY seq LIMIT ?',(min(100,limit),))]

    def ack(self,ids):
        with self.connection() as db:
            db.executemany('DELETE FROM pending WHERE event_id=?',[(str(id),) for id in ids])

    def increment(self,name):
        if name not in {'dropped_events','collection_errors'}:
            raise ValueError('Unknown counter')
        with self.connection() as db:
            db.execute('UPDATE counters SET value=value+1 WHERE name=?',(name,))

    def stats(self):
        with self.connection() as db:
            stats = dict(db.execute('SELECT name,value FROM counters').fetchall(),
                        active_sampling_errors=db.execute('SELECT COUNT(*) FROM sampling_issues').fetchone()[0],
                        queue_depth=db.execute('SELECT COUNT(*) FROM pending').fetchone()[0])
            root,generation,status,scanned,reused,errors = db.execute(
                'SELECT root_key,generation,status,scanned,reused,errors FROM baseline_scan WHERE id=1').fetchone()
            if status == 'ready' and (errors or stats['active_sampling_errors']):
                status = 'partial'
            stats.update(baseline_status=status,baseline_scanned=scanned,baseline_reused=reused,
                         baseline_scan_errors=errors,baseline_files=db.execute(
                             'SELECT COUNT(*) FROM baselines WHERE root_key=? AND generation=?',
                             (root,generation)).fetchone()[0])
            return stats

    def record_sample(self, path, status):
        key = path_key(path)
        with self.connection() as db:
            if status == 'removed':
                prefix = key.rstrip('/') + '/'
                db.execute('DELETE FROM sampling_issues WHERE path_key=? OR substr(path_key,1,?)=?',
                           (key,len(prefix),prefix))
            elif status == 'ok':
                resolved = db.execute('DELETE FROM sampling_issues WHERE path_key=?', (key,)).rowcount
                if resolved:
                    db.execute("UPDATE counters SET value=value+1 WHERE name='recovered_samples'")
            elif status in {'unavailable', 'unsafe_path'}:
                db.execute('INSERT OR IGNORE INTO sampling_issues(path_key,path) VALUES (?,?)', (key,path))

    def sampling_issues(self, limit=1000):
        """Page through one startup scan; limit bounds each page, not the scan."""
        if limit < 1:
            raise ValueError('Sampling recovery page size must be positive')
        with self.connection() as db:
            last_row = db.execute('SELECT COALESCE(MAX(rowid),0) FROM sampling_issues').fetchone()[0]
        cursor = 0
        while cursor < last_row:
            with self.connection() as db:
                rows = db.execute('SELECT rowid,path FROM sampling_issues WHERE rowid>? AND rowid<=? ORDER BY rowid LIMIT ?',
                                  (cursor,last_row,min(limit,1000))).fetchall()
            if not rows:
                break
            cursor = rows[-1][0]
            yield from (row[1] for row in rows)
