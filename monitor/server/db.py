from contextlib import contextmanager
from datetime import datetime
import hashlib
import hmac
import json
import re
import secrets
import sqlite3
from monitor.contracts import utcnow, Event
from dataclasses import asdict
from monitor.server.rules import RuleConfig
from monitor.server.detection import evaluate_window

class Conflict(ValueError):
    pass

class Store:
    def __init__(self, path, rules=None):
        self.path = path
        self.rules = rules or RuleConfig()
        with self.connection() as db:
            db.executescript('''
                PRAGMA journal_mode=WAL;
                CREATE TABLE IF NOT EXISTS endpoints (
                    id TEXT PRIMARY KEY, secret_hash TEXT NOT NULL, heartbeat TEXT, health TEXT);
                CREATE TABLE IF NOT EXISTS events (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT, endpoint_id TEXT NOT NULL,
                    event_id TEXT NOT NULL, observed_at REAL NOT NULL, received_at REAL NOT NULL,
                    bucket INTEGER NOT NULL, eligibility TEXT NOT NULL, payload TEXT NOT NULL,
                    UNIQUE(endpoint_id,event_id));
                CREATE INDEX IF NOT EXISTS events_bucket ON events(endpoint_id,bucket);
                CREATE INDEX IF NOT EXISTS events_received ON events(endpoint_id,received_at);
                CREATE TABLE IF NOT EXISTS windows (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT, endpoint_id TEXT NOT NULL, bucket INTEGER NOT NULL,
                    config TEXT NOT NULL, features TEXT, decision TEXT, closed INTEGER NOT NULL DEFAULT 0,
                    UNIQUE(endpoint_id,bucket));
                CREATE TABLE IF NOT EXISTS alerts (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT, endpoint_id TEXT NOT NULL,
                    bucket INTEGER NOT NULL, payload TEXT NOT NULL, UNIQUE(endpoint_id,bucket));
            ''')

    @contextmanager
    def connection(self):
        db = sqlite3.connect(self.path, timeout=10)
        db.row_factory = sqlite3.Row
        try:
            with db:
                yield db
        finally:
            db.close()

    def provision_endpoint(self, endpoint_id: str) -> str:
        if not re.fullmatch(r'[a-zA-Z0-9_-]{1,128}', endpoint_id):
            raise ValueError('Invalid endpoint ID')
        secret = secrets.token_urlsafe(32)
        with self.connection() as db:
            db.execute('INSERT INTO endpoints(id,secret_hash) VALUES (?,?)',
                       (endpoint_id, hashlib.sha256(secret.encode()).hexdigest()))
        return secret

    def authenticate(self, endpoint_id, secret):
        with self.connection() as db:
            row = db.execute('SELECT secret_hash FROM endpoints WHERE id=?',(endpoint_id,)).fetchone()
        digest = hashlib.sha256(secret.encode()).hexdigest()
        return bool(row and hmac.compare_digest(row['secret_hash'], digest))

    def ingest(self, endpoint_id, events, received_at):
        accepted = 0
        timestamp = received_at.timestamp()
        bucket = int(timestamp // 10) * 10
        with self.connection() as db:
            db.execute('BEGIN IMMEDIATE')
            for event in events:
                payload = event.model_dump_json()
                old = db.execute('SELECT payload FROM events WHERE endpoint_id=? AND event_id=?',
                                 (endpoint_id,str(event.event_id))).fetchone()
                if old:
                    if old['payload'] != payload:
                        raise Conflict('Event UUID reused with different content')
                    continue
                lag = timestamp - event.observed_at.timestamp()
                eligibility = 'replay' if event.source == 'replay' else 'delayed' if lag > 30 else 'clock_skewed' if lag < -30 else 'live'
                db.execute('INSERT OR IGNORE INTO windows(endpoint_id,bucket,config) VALUES (?,?,?)',
                           (endpoint_id,bucket,json.dumps(asdict(self.rules))))
                closed = db.execute('SELECT closed FROM windows WHERE endpoint_id=? AND bucket=?',(endpoint_id,bucket)).fetchone()[0]
                if closed and eligibility == 'live':
                    eligibility = 'late_ingest'
                db.execute('INSERT INTO events(endpoint_id,event_id,observed_at,received_at,bucket,eligibility,payload) VALUES (?,?,?,?,?,?,?)',
                           (endpoint_id,str(event.event_id),event.observed_at.timestamp(),timestamp,bucket,eligibility,payload))
                accepted += 1
        return dict(accepted=accepted, duplicates=len(events)-accepted)

    def count_events(self):
        with self.connection() as db:
            return db.execute('SELECT COUNT(*) FROM events').fetchone()[0]

    def close_due_windows(self, now):
        with self.connection() as db:
            db.execute('BEGIN IMMEDIATE')
            windows = db.execute('SELECT * FROM windows WHERE closed=0 AND bucket+10<=? ORDER BY bucket,seq',(now.timestamp(),)).fetchall()
            for window in windows:
                previous = db.execute('SELECT bucket,payload FROM alerts WHERE endpoint_id=? AND bucket<? ORDER BY bucket DESC LIMIT 1',
                                      (window['endpoint_id'],window['bucket'])).fetchone()
                consumed_clause = ''
                parameters = [window['endpoint_id'],window['bucket']-10,window['bucket']+10]
                if previous:
                    payload = json.loads(previous['payload'])
                    if 'last_event_seq' in payload:
                        # Receipt timestamps can precede acquisition of SQLite's
                        # write lock, so insertion sequence is not a time cursor.
                        consumed_clause = ' AND received_at>?'
                        parameters.append(payload['window_end'])
                    else:
                        # Legacy fixed buckets included their start, not their end.
                        consumed_clause = ' AND received_at>=?'
                        parameters.append(previous['bucket']+10)
                rows = db.execute('SELECT seq,payload,eligibility,received_at FROM events WHERE endpoint_id=? AND received_at>=? AND received_at<?'
                                  + consumed_clause + ' ORDER BY received_at,seq', parameters).fetchall()
                result = evaluate_window(rows,RuleConfig(**json.loads(window['config'])),window['bucket'])
                features, decision = result['features'], result['decision']
                decision = dict(decision,window_start=result['window_start'],window_end=result['window_end'])
                db.execute('UPDATE windows SET closed=1,features=?,decision=? WHERE seq=?',
                           (json.dumps(features),json.dumps(decision),window['seq']))
                if decision['score'] >= 40:
                    payload = dict(**decision,features=features,last_event_seq=result['last_event_seq'],created_at=now.isoformat())
                    db.execute('INSERT OR IGNORE INTO alerts(endpoint_id,bucket,payload) VALUES (?,?,?)',
                               (window['endpoint_id'],window['bucket'],json.dumps(payload)))
            return len(windows)

    def prune(self, now, retention_days):
        cutoff = now.timestamp() - retention_days*86400
        with self.connection() as db:
            db.execute('DELETE FROM events WHERE bucket IN (SELECT bucket FROM windows w WHERE w.endpoint_id=events.endpoint_id AND w.closed=1 AND w.bucket+10<?)',(cutoff,))
            db.execute('DELETE FROM alerts WHERE bucket+10<?',(cutoff,))
            db.execute('DELETE FROM windows WHERE closed=1 AND bucket+10<?',(cutoff,))

    def heartbeat(self, heartbeat):
        with self.connection() as db:
            db.execute('UPDATE endpoints SET heartbeat=?,health=? WHERE id=?',
                       (utcnow().isoformat(), heartbeat.model_dump_json(),heartbeat.endpoint_id))

    def endpoints(self):
        with self.connection() as db:
            rows = db.execute('SELECT id,heartbeat,health FROM endpoints ORDER BY id').fetchall()
        return [dict(id=r['id'], heartbeat=r['heartbeat'], health=json.loads(r['health']) if r['health'] else None) for r in rows]
