"""Verify native Office UI smoke evidence and evaluate an already frozen model."""
import argparse
from datetime import datetime, timedelta, timezone
from itertools import groupby
import json
import math
from pathlib import Path, PurePosixPath, PureWindowsPath
import tempfile
import xml.etree.ElementTree as ET
from zipfile import ZipFile, BadZipFile

from monitor.contracts import Event
from monitor.dataset.schema import FEATURE_NAMES, PROFILE, WINDOW_SECONDS, aware, make_windows
from monitor.ml.native import sha256
from monitor.server.db import Store


PROTOCOL = 'native_office_ui_smoke_v1'
OUTPUTS = {'word': 'outputs/word-check.docx', 'excel': 'outputs/excel-check.xlsx'}
PROGRAMS = {'word': ('word_processor', 'winword.exe'), 'excel': ('spreadsheet', 'excel.exe')}


def _digest(value):
    return isinstance(value, str) and len(value) == 64 and all(c in '0123456789abcdef' for c in value)


def _checked(root, name):
    if (not isinstance(name, str) or '\\' in name or ':' in name
            or PurePosixPath(name).is_absolute() or '..' in PurePosixPath(name).parts):
        raise ValueError('Invalid evidence path')
    path = (root / name).resolve()
    if not path.is_relative_to(root):
        raise ValueError('Evidence is outside its directory')
    return path


def _content(path, application):
    """Check the generated final file, in addition to the recorded UI assertions."""
    with ZipFile(path) as archive:
        if application == 'word':
            document = ET.fromstring(archive.read('word/document.xml'))
            text = ''.join(document.itertext())
            if not all(marker in text for marker in ('W20261208A', 'W20261208B')):
                raise ValueError('Word initial/resaved markers are missing')
        else:
            namespace = {'s': 'http://schemas.openxmlformats.org/spreadsheetml/2006/main'}
            strings = ET.fromstring(archive.read('xl/sharedStrings.xml'))
            sheet = ET.fromstring(archive.read('xl/worksheets/sheet1.xml'))
            cell = sheet.find("s:sheetData/s:row/s:c[@r='A2']", namespace)
            if ('E20261208A' not in ''.join(strings.itertext()) or cell is None
                    or cell.findtext('s:f', namespaces=namespace) != 'SUM(10,20,40)'
                    or cell.findtext('s:v', namespaces=namespace) != '70'):
                raise ValueError('Excel resaved formula/value is missing')


def load_office_smoke(directory):
    """Return verified, recomputed holdout windows; never admit these to training."""
    root = Path(directory).resolve()
    try:
        manifest = json.loads((root / 'manifest.json').read_text(encoding='utf-8'))
        if (manifest.get('protocol') != PROTOCOL or manifest.get('feature_profile') != PROFILE
                or manifest.get('captures') != ['word', 'excel'] or manifest.get('training_admitted') is not False):
            raise ValueError('Unsupported Office smoke provenance')
        expected = {f'{app}/{suffix}' for app, name in OUTPUTS.items()
                    for suffix in ('capture.json', 'events.jsonl', f'artifacts/{name}')}
        if set(manifest['files']) != expected:
            raise ValueError('Office evidence inventory differs')
        for name, digest in manifest['files'].items():
            if sha256(_checked(root, name)) != digest:
                raise ValueError(f'Office evidence hash mismatch: {name}')
        actual = {p.relative_to(root).as_posix() for p in root.rglob('*') if p.is_file()}
        if actual != expected | {'manifest.json'}:
            raise ValueError('Office evidence contains missing or unlisted files')
        captures = []
        all_event_ids = set()
        for app, name in OUTPUTS.items():
            meta = json.loads((root / app / 'capture.json').read_text(encoding='utf-8'))
            if (meta.get('application') != app or meta.get('recording_protocol') != PROTOCOL
                    or meta.get('feature_profile') != PROFILE or meta.get('training_admitted') is not False
                    or meta.get('ui_operations_verified') is not True or meta.get('timeout') is not False
                    or meta.get('shutdown_complete') is not True):
                raise ValueError('Office UI operations were not completed and verified')
            health = meta['health']
            if (health.get('baseline_status') != 'ready'
                    or any(health.get(key) is not True for key in ('observer_alive', 'worker_alive'))
                    or any(type(health.get(key)) is not int or health[key] != 0 for key in (
                        'dropped_events', 'active_sampling_errors', 'queue_depth', 'baseline_scan_errors',
                        'collector_queue', 'pending_samples', 'observer_queue'))):
                raise ValueError('Office collection was incomplete or degraded')
            operations = meta['operations']
            initial = operations['initial']
            program = meta['program']
            family, executable = PROGRAMS[app]
            program_path = PureWindowsPath(program.get('path', ''))
            if (program.get('application') != app or program.get('family') != family
                    or program.get('available') is not True or not program_path.is_absolute()
                    or program_path.name.lower() != executable or not _digest(program.get('sha256'))
                    or not isinstance(program.get('version'), str) or not program['version'].strip()
                    or not _digest(initial.get('sha256')) or type(initial.get('bytes')) is not int
                    or initial['bytes'] <= 0 or initial.get('phase') != 'initial_save'
                    or (app == 'word' and initial.get('marker') != 'W20261208A')
                    or (app == 'excel' and (initial.get('formula_value') != 60
                                           or operations.get('final_formula_value') != 70))):
                raise ValueError('Office program or initial content evidence is incomplete')
            artifact = root / app / 'artifacts' / name
            final_hash = sha256(artifact)
            if (any(operations.get(key) is not True for key in (
                    'create', 'save', 'reopened_content_verified', 'edit', 'resave', 'closed'))
                    or operations['initial'].get('verified') is not True
                    or operations['initial'].get('sha256') == final_hash
                    or operations.get('final_sha256') != final_hash
                    or meta['files'] != [dict(path=name, bytes=artifact.stat().st_size, sha256=final_hash)]):
                raise ValueError('Office save/reopen/edit evidence is incomplete')
            _content(artifact, app)
            raw = root / app / 'events.jsonl'
            records = [json.loads(line) for line in raw.read_text(encoding='utf-8').splitlines()]
            if not records or meta['events'] != len(records) or meta['raw_sha256'] != sha256(raw):
                raise ValueError('Office raw event count/hash differs')
            saves = []
            for record in records:
                event = Event.model_validate(record['event'])
                if event.event_id in all_event_ids:
                    raise ValueError('Duplicate Office event ID')
                all_event_ids.add(event.event_id)
                if event.source != 'live' or not -30 <= (aware(record['received_at']) - event.observed_at).total_seconds() <= 30:
                    raise ValueError('Office capture contains excluded/delayed events')
                installed = event.kind == 'moved' and event.dest_path == name
                written = event.kind in ('created', 'modified') and event.path == name
                if event.sample_status == 'ok' and (installed or written):
                    saves.append((aware(record['received_at']), event.size))
            initial_times = [stamp for stamp, size in saves if size == initial['bytes']]
            final_times = [stamp for stamp, size in saves if size == artifact.stat().st_size]
            if not initial_times or not final_times or min(initial_times) >= max(final_times):
                raise ValueError('Native telemetry does not corroborate initial save and subsequent resave')
            windows = make_windows(records, start=meta['started_at'], end=meta['finished_at'], source_kind='controlled_benign')
            if not windows or not any(row['total'] for row in windows):
                raise ValueError('Office smoke recording has no complete active windows')
            captures.append(dict(application=app, metadata=meta, records=records, windows=windows))
        return captures
    except (KeyError, TypeError, OSError, BadZipFile, ET.ParseError) as exc:
        raise ValueError(f'Invalid Office evidence: {exc}') from exc


def load_frozen_model(directory):
    import xgboost as xgb

    root = Path(directory).resolve()
    meta = json.loads((root / 'metadata.json').read_text(encoding='utf-8'))
    if (meta.get('feature_profile') != PROFILE or meta.get('feature_names') != list(FEATURE_NAMES)
            or meta.get('window_seconds') != WINDOW_SECONDS or meta.get('native_feature_compatible') is not True
            or meta.get('status') != 'offline_native_candidate'
            or sha256(root / 'model.json') != meta.get('model_sha256')):
        raise ValueError('Model hash or native feature contract differs')
    threshold = meta.get('threshold')
    # One float32 step above 1 is the valid all-negative threshold.
    if type(threshold) not in (float, int) or not math.isfinite(threshold) or not 0 <= threshold <= 1. + 2.**-23:
        raise ValueError('Invalid frozen threshold')
    model = xgb.XGBClassifier()
    model.load_model(root / 'model.json')
    if model.n_features_in_ != len(FEATURE_NAMES):
        raise ValueError('Saved model feature count differs')
    return model, meta


def _rule_replay(records, database):
    store = Store(database)
    store.provision_endpoint('office-smoke')
    parsed = sorted(((aware(r['received_at']), Event.model_validate(r['event'])) for r in records),
                    key=lambda row: row[0])
    for stamp, group in groupby(parsed, key=lambda row: row[0]):
        store.ingest('office-smoke', [event for _, event in group], stamp)
    store.close_due_windows(parsed[-1][0] + timedelta(seconds=30))
    with store.connection() as connection:
        alerts = [json.loads(row['payload']) for row in connection.execute('SELECT payload FROM alerts ORDER BY bucket')]
        windows = connection.execute('SELECT COUNT(*) FROM windows').fetchone()[0]
    return dict(alert_count=len(alerts), alerts=alerts, closed_windows=windows)


def evaluate_office(captures_directory, model_directory, scratch):
    import numpy as np

    captures = load_office_smoke(captures_directory)
    model, metadata = load_frozen_model(model_directory)
    # Office sessions are external holdouts, not extra validation/training rows.
    if any(set(partition['families']) & {'word_processor', 'spreadsheet'}
           for name, partition in metadata['partitions'].items() if name in ('train', 'validation')):
        raise ValueError('Office family was already used for training/selection')
    scratch = Path(scratch).resolve()
    scratch.mkdir(parents=True, exist_ok=True)
    reports = []
    with tempfile.TemporaryDirectory(prefix='office-evaluation-', dir=scratch) as temporary:
        for capture in captures:
            rows = capture['windows']
            matrix = np.asarray([[row[name] for name in FEATURE_NAMES] for row in rows], dtype=float)
            scores = model.predict_proba(matrix)[:, 1].astype(float)
            if not np.all(np.isfinite(scores)) or np.any((scores < 0) | (scores > 1)):
                raise ValueError('Model returned invalid Office scores')
            flagged = scores >= metadata['threshold']
            active = np.asarray([row['total'] > 0 for row in rows])
            meta = capture['metadata']
            reports.append(dict(application=capture['application'], events=len(capture['records']),
                                seconds=(aware(meta['finished_at']) - aware(meta['started_at'])).total_seconds(),
                                windows=len(rows), nonempty_windows=int(active.sum()),
                                flagged_windows=int(flagged.sum()), flagged_nonempty_windows=int((flagged & active).sum()),
                                session_flagged=bool(flagged.any()), max_score=float(scores.max()),
                                max_nonempty_score=float(scores[active].max()), health=meta['health'],
                                operations=meta['operations'], rule_replay=_rule_replay(capture['records'],
                                    Path(temporary) / f"{capture['application']}.db")))
    return dict(created_at=datetime.now(timezone.utc).isoformat(), protocol=PROTOCOL, feature_profile=PROFILE,
                training_admitted=False, used_for_model_selection=False,
                capture_manifest_sha256=sha256(Path(captures_directory) / 'manifest.json'),
                model_sha256=metadata['model_sha256'], model_metadata_sha256=sha256(Path(model_directory) / 'metadata.json'),
                threshold=metadata['threshold'], applications=reports,
                limitations=['Two generated desktop smoke sessions on one machine; not a representative Office benchmark.',
                             'Filesystem events have no process attribution; labels describe the controlled session.',
                             'Overlapping windows and long idle periods are correlated; inspect nonempty counts.',
                             'Historical transient sampling errors are retained; unavailable measurements remain missing.',
                             'Office COM is still denied; these recordings do not validate the disabled COM runners.'])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--captures', type=Path, required=True)
    parser.add_argument('--model', type=Path, required=True)
    parser.add_argument('--scratch', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    report = evaluate_office(args.captures, args.model, args.scratch)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open('x', encoding='utf-8') as stream:
        json.dump(report, stream, indent=2, allow_nan=False)
        stream.write('\n')
    print(json.dumps(report, indent=2, allow_nan=False))


if __name__ == '__main__':
    main()
