from contextlib import contextmanager
import sqlite3
from monitor.contracts import Event

class Spool:
    def __init__(self,path):
        self.path=path
        with self.connection() as db:
            db.executescript('''PRAGMA journal_mode=WAL;
                CREATE TABLE IF NOT EXISTS pending(seq INTEGER PRIMARY KEY AUTOINCREMENT,event_id TEXT UNIQUE NOT NULL,payload TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS counters(name TEXT PRIMARY KEY,value INTEGER NOT NULL);
                INSERT OR IGNORE INTO counters VALUES ('dropped_events',0),('collection_errors',0);''')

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
            return dict(db.execute('SELECT name,value FROM counters').fetchall(),
                        queue_depth=db.execute('SELECT COUNT(*) FROM pending').fetchone()[0])
