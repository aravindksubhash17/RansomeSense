"""MarauderMap IRP summaries, deliberately separate from watchdog features."""
import csv
from dataclasses import dataclass, field
import hashlib
from itertools import chain
import json
import ntpath
from pathlib import Path
import random

FEATURE_PROFILE = 'maraudermap_irp_mutations_v1'
FEATURE_NAMES = ('modified', 'renamed', 'deleted', 'modified_files',
                 'renamed_files', 'deleted_files', 'unique_files', 'directories')
WINDOW_SECONDS = 10
WINDOW_TICKS = WINDOW_SECONDS * 10_000_000  # Windows FILETIME: 100 ns
HEADER = ('time major_opr minor_opr process_name pid tid parent_pid buffer_length '
          'entropy_bit_based entropy_byte_based file_name is_rename is_delete file_size offset').split()


@dataclass(frozen=True)
class Sample:
    group_id: str
    label: int
    window: int
    features: tuple[int, ...]


@dataclass
class _Window:
    modified: int = 0
    renamed: int = 0
    deleted: int = 0
    modified_files: set[str] = field(default_factory=set)
    renamed_files: set[str] = field(default_factory=set)
    deleted_files: set[str] = field(default_factory=set)

    def features(self):
        paths = self.modified_files | self.renamed_files | self.deleted_files
        return (self.modified, self.renamed, self.deleted, len(self.modified_files),
                len(self.renamed_files), len(self.deleted_files), len(paths),
                len({ntpath.dirname(p) for p in paths}))


def _uint(value, name):
    if not isinstance(value, str) or not value.isascii() or not value.isdecimal():
        raise ValueError(f'{name} must be an unsigned integer')
    number = int(value)
    if number > 2**63-1:
        raise ValueError(f'{name} exceeds 64-bit range')
    return number


def read_trace(path: Path, group_id: str, label: int, *, _windows=None) -> list[Sample]:
    """Return active mutation windows. Capture labels are intentionally weak.

    IRP_MJ_CREATE includes opens, so it is NOT a file-created notification.
    Byte entropy describes an I/O buffer, NOT Sentinel's sampled file prefix.
    Neither field is used. Rows need not be in timestamp order.
    """
    if type(label) is not int or label not in (0, 1) or not isinstance(group_id, str) or not group_id:
        raise ValueError('A nonempty capture ID and binary integer label are required')
    windows = {} if _windows is None else _windows
    with Path(path).open(encoding='utf-8-sig', newline='') as stream:
        reader = csv.reader(stream, delimiter='\t')
        first = next(reader, None)
        if first == HEADER:
            rows = reader
        elif first is not None and len(first)==len(HEADER) and first[0].isascii() and first[0].isdecimal() and first[1].startswith('IRP_'):
            rows = chain([first], reader)
        else:
            raise ValueError(f'{path}:1: unexpected IRP header or headerless record')
        for values in rows:
            try:
                if values == HEADER:
                    continue  # Published benign logs also concatenate recordings.
                if len(values) != len(HEADER):
                    raise ValueError('wrong column count')
                row = dict(zip(HEADER, values))
                ticks = _uint(row['time'], 'time')
                length = _uint(row['buffer_length'], 'buffer_length')
                rename = _uint(row['is_rename'], 'is_rename')
                delete = _uint(row['is_delete'], 'is_delete')
                if rename not in (0, 1) or delete not in (0, 1):
                    raise ValueError('operation flags must be 0 or 1')
                modified = row['major_opr'] == 'IRP_MJ_WRITE' and length > 0
                # Flags originate from file information operations in this log schema.
                renamed = row['major_opr'] == 'IRP_MJ_SET_INFORMATION' and bool(rename)
                deleted = row['major_opr'] == 'IRP_MJ_SET_INFORMATION' and bool(delete)
                if not (modified or renamed or deleted):
                    continue
                if not row['file_name'].strip() or '\x00' in row['file_name']:
                    raise ValueError('mutation requires a file name')
                key = ntpath.normcase(ntpath.normpath(row['file_name']))
                bucket = ticks // WINDOW_TICKS
                if bucket not in windows:
                    if len(windows) >= 100_000:
                        raise ValueError('too many active windows in one capture')
                    windows[bucket] = _Window()
                w = windows[bucket]
                if modified:
                    w.modified += 1
                    w.modified_files.add(key)
                if renamed:
                    w.renamed += 1
                    w.renamed_files.add(key)
                if deleted:
                    w.deleted += 1
                    w.deleted_files.add(key)
            except ValueError as exc:
                raise ValueError(f'{path.name}:{reader.line_num}: {exc}') from exc
    return [Sample(group_id, label, key, windows[key].features()) for key in sorted(windows)]


def sha256_file(path):
    with Path(path).open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def load_dataset(manifest_path: Path):
    manifest_path = Path(manifest_path).resolve()
    manifest = json.loads(manifest_path.read_text(encoding='utf-8'))
    if manifest.get('schema_version') != 1 or not isinstance(manifest.get('entries'), list) or not manifest['entries']:
        raise ValueError('Expected nonempty version-1 source manifest')
    group_labels, hashes = {}, set()
    prepared = {}
    for entry in manifest['entries']:
        path = (manifest_path.parent / entry['path']).resolve()
        if not path.is_relative_to(manifest_path.parent):
            raise ValueError('Trace path is outside the manifest directory')
        if path.suffix != '.txt':
            raise ValueError('Only inert .txt IRP logs are accepted')
        if type(entry['label']) is not int or entry['label'] not in (0, 1):
            raise ValueError('Source label must be integer 0 or 1')
        if not isinstance(entry['group_id'], str) or not entry['group_id']:
            raise ValueError('Source capture ID is required')
        if path.stat().st_size != entry['bytes']:
            raise ValueError(f'Size mismatch: {path.name}')
        digest = sha256_file(path)
        if digest != entry['sha256']:
            raise ValueError(f'SHA-256 mismatch: {path.name}')
        if digest in hashes:
            raise ValueError('Duplicate capture content')
        group = entry['group_id']
        if group in group_labels and group_labels[group] != entry['label']:
            raise ValueError('Capture fragments have conflicting labels')
        group_labels[group] = entry['label']
        hashes.add(digest)
        prepared.setdefault(group, []).append(path)
    samples = []
    capture_summary = []
    for group, paths in sorted(prepared.items()):
        windows = {}
        for path in sorted(paths):
            rows = read_trace(path, group, group_labels[group], _windows=windows)
        samples.extend(rows)
        capture_summary.append(dict(group_id=group, label=group_labels[group], active_windows=len(rows)))
    provenance = dict(manifest, manifest_sha256=sha256_file(manifest_path), captures=capture_summary)
    return samples, provenance


def split_captures(samples: list[Sample], seed: int = 20261207):
    """60/20/20 by capture, stratified by capture label; no row shuffling."""
    groups = {}
    for sample in samples:
        if sample.label not in (0, 1):
            raise ValueError('Expected binary labels')
        if sample.group_id in groups and groups[sample.group_id] != sample.label:
            raise ValueError('Capture has conflicting labels')
        groups[sample.group_id] = sample.label
    assigned = {}
    rng = random.Random(seed)
    for label in (0, 1):
        ids = sorted(g for g, value in groups.items() if value == label)
        if len(ids) < 3:
            raise ValueError('At least three distinct active captures per class are required')
        rng.shuffle(ids)
        held = max(1, len(ids)//5)
        for index, group in enumerate(ids):
            assigned[group] = 'test' if index < held else 'validation' if index < 2*held else 'train'
    return {name: [i for i, s in enumerate(samples) if assigned[s.group_id] == name]
            for name in ('train', 'validation', 'test')}
