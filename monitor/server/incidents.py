"""Endpoint-local incident correlation, inside the alert insertion transaction."""
import json
from pathlib import PurePosixPath

GAP_SECONDS = 120
MAX_SPAN_SECONDS = 1800


def path_context(events):
    paths = sorted({p.casefold() for event in events for p in (event.path, event.dest_path) if p})
    scopes = sorted({str(PurePosixPath(p).parent) for p in paths})
    # Bounded summaries, not exhaustive forensic inventories; raw events remain retained.
    return scopes[:128], paths[:12]


def correlate(db, endpoint, payload, scopes, paths):
    at = payload['window_end']
    candidates = db.execute('SELECT * FROM incidents WHERE endpoint_id=? AND last_seen>=? AND last_seen<=? '
                            'AND first_seen>=? ORDER BY last_seen DESC,seq DESC LIMIT 200',
                            (endpoint, at-GAP_SECONDS, at, at-MAX_SPAN_SECONDS)).fetchall()
    match = next((r for r in candidates if set(scopes) & set(json.loads(r['payload'])['scopes'])), None)
    details = dict(scopes=scopes, affected_paths=paths, latest_evidence=payload,
                   correlation='same endpoint + shared parent directory + gap <=120s; max span 30m',
                   path_summary_truncated=len(paths) >= 12 or len(scopes) >= 128)
    if match:
        old = json.loads(match['payload'])
        details['scopes'] = sorted(set(old['scopes']) | set(scopes))[:128]
        details['affected_paths'] = sorted(set(old['affected_paths']) | set(paths))[:12]
        details['path_summary_truncated'] |= old.get('path_summary_truncated', False)
        score = max(match['score'], payload['score'])
        db.execute('UPDATE incidents SET last_seen=?,alert_count=alert_count+1,score=?,severity=?,payload=? WHERE seq=?',
                   (at, score, 'high' if score >= 70 else 'elevated', json.dumps(details), match['seq']))
        return match['seq']
    return db.execute('INSERT INTO incidents(endpoint_id,first_seen,last_seen,alert_count,score,severity,payload) '
                      'VALUES (?,?,?,1,?,?,?)',
                      (endpoint, payload['window_start'], at, payload['score'], payload['severity'], json.dumps(details))).lastrowid
