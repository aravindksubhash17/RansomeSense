"""Separate, verified native-window and static-PE training contracts."""
from collections import Counter, defaultdict
import csv
from dataclasses import dataclass, replace
import hashlib
import json
import math
from pathlib import Path, PurePosixPath
import re
import struct

from monitor.dataset.schema import FEATURE_NAMES, PROFILE
from monitor.ml.native import load_native, NULLABLE, sha256

PE_PROFILE = 'static_pe_v1'
PE_FEATURES = ('Machine', 'DebugSize', 'DebugRVA', 'MajorImageVersion', 'MajorOSVersion',
               'ExportRVA', 'ExportSize', 'IatVRA', 'MajorLinkerVersion', 'MinorLinkerVersion',
               'NumberOfSections', 'SizeOfStackReserve', 'DllCharacteristics', 'ResourceSize',
               'BitcoinAddresses')
CONTRACTS = {PROFILE: FEATURE_NAMES, PE_PROFILE: PE_FEATURES}
PARTITIONS = ('train', 'validation', 'test')


@dataclass(frozen=True)
class Example:
    row_id: str
    group: str
    cohort: str
    partition: str
    label: int
    features: tuple


@dataclass(frozen=True)
class Dataset:
    profile: str
    feature_names: tuple
    rows: tuple
    provenance: dict


def pattern_key(values):
    """Models consume float32: group even distinct integers that round alike."""
    try:
        values = tuple(float(value) if value else 0. for value in values)
        if any(not math.isfinite(v) or v < 0 for v in values):
            raise ValueError('Invalid pattern values')
        packed = struct.pack('<' + 'f' * len(values), *values)
    except (OverflowError, TypeError, struct.error) as exc:
        raise ValueError('Features must be representable as finite float32') from exc
    return hashlib.sha256(packed).hexdigest()


def validate_dataset(data):
    if data.profile not in CONTRACTS or tuple(data.feature_names) != CONTRACTS[data.profile]:
        raise ValueError('Unknown or mismatched feature profile')
    split = {name: [] for name in PARTITIONS}
    ids, owners, cohort_owners, group_cohorts = set(), {}, {}, {}
    for index, row in enumerate(data.rows):
        if (not row.row_id or row.row_id in ids or not row.group or not row.cohort
                or row.partition not in split or type(row.label) is not int or row.label not in (0, 1)):
            raise ValueError('Invalid or duplicate row identifier, group, partition or label')
        ids.add(row.row_id)
        for key, mapping in ((row.group, owners), (row.cohort, cohort_owners)):
            if key in mapping and mapping[key] != row.partition:
                raise ValueError('A group/cohort crosses partitions')
            mapping[key] = row.partition
        if row.group in group_cohorts and group_cohorts[row.group] != row.cohort:
            raise ValueError('A group has conflicting cohorts')
        group_cohorts[row.group] = row.cohort
        if len(row.features) != len(data.feature_names):
            raise ValueError('Wrong feature length/order')
        for name, value in zip(data.feature_names, row.features):
            if value is None and data.profile == PROFILE and name in NULLABLE:
                continue
            if type(value) not in (float, int) or not math.isfinite(value) or value < 0 or value > 3.4028234e38:
                raise ValueError(f'Invalid feature: {name}')
        if data.profile == PE_PROFILE and row.group != pattern_key(row.features):
            raise ValueError('Static PE group differs from the input pattern')
        split[row.partition].append(index)
    if any({data.rows[i].label for i in indices} != {0, 1} for indices in split.values()):
        raise ValueError('Each partition needs both classes')
    return split


def load_native_data(directory):
    samples, provenance = load_native(directory)
    rows = tuple(Example(f'{s.capture_id}:{i}', s.capture_id, s.family, s.partition, s.label, s.features)
                 for i, s in enumerate(samples))
    result = Dataset(PROFILE, FEATURE_NAMES, rows, provenance)
    validate_dataset(result)
    return result


def verify_package(directory):
    root = Path(directory).resolve()
    manifest = json.loads((root / 'manifest.json').read_text(encoding='utf-8'))
    files = manifest.get('files')
    if manifest.get('package_version') != 1 or not isinstance(files, dict):
        raise ValueError('Unsupported Kaggle source manifest')
    actual = {p.relative_to(root).as_posix() for p in root.rglob('*') if p.is_file()}
    if actual != set(files) | {'manifest.json'}:
        raise ValueError('Source inventory differs from manifest')
    for name, digest in files.items():
        if (not isinstance(name, str) or '\\' in name or ':' in name
                or PurePosixPath(name).is_absolute() or '..' in PurePosixPath(name).parts):
            raise ValueError('Invalid source path')
        path = (root / name).resolve()
        if not path.is_relative_to(root) or sha256(path) != digest:
            raise ValueError(f'Source hash mismatch: {name}')
    for required in ('static-pe/data_file.csv', 'static-pe/provenance.json'):
        if required not in files:
            raise ValueError('Missing static PE source')
    return root, manifest


def load_pe(directory, *, seed=20261208):
    import numpy as np
    from sklearn.model_selection import StratifiedGroupKFold

    root, manifest = verify_package(directory)
    rows, seen = [], set()
    with (root / 'static-pe/data_file.csv').open(newline='', encoding='utf-8-sig') as stream:
        reader = csv.DictReader(stream)
        if reader.fieldnames != ['FileName', 'md5Hash', *PE_FEATURES, 'Benign']:
            raise ValueError('Unsupported PE columns/order')
        for item in reader:
            identity = item['md5Hash'].lower()
            if not re.fullmatch('[0-9a-f]{32}', identity) or identity in seen:
                raise ValueError('Invalid or duplicate file hash')
            seen.add(identity)
            if (None in item or item['Benign'] not in ('0', '1')
                    or any(not re.fullmatch(r'[0-9]+', item[name] or '') for name in PE_FEATURES)):
                raise ValueError('PE features must be nonnegative integers and Benign must be 0/1')
            values = tuple(int(item[name]) for name in PE_FEATURES)
            group = pattern_key(values)
            rows.append(Example(identity, group, group, 'train', 1 - int(item['Benign']), values))
    if len({r.group for r in rows}) < 5 or {r.label for r in rows} != {0, 1}:
        raise ValueError('Need at least five pattern groups and both classes')
    folds = StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=seed)
    # Fixed allocation: no retries based on favorable class balance or scores.
    for fold, (_, indices) in enumerate(folds.split(np.zeros(len(rows)), [r.label for r in rows], [r.group for r in rows])):
        partition = 'test' if fold == 0 else 'validation' if fold == 1 else 'train'
        for i in indices:
            rows[i] = replace(rows[i], partition=partition)
    groups = defaultdict(list)
    for r in rows:
        groups[r.group].append(r.label)
    conflicting = [labels for labels in groups.values() if len(set(labels)) > 1]
    provenance = dict(dataset=str(root), source=json.loads((root / 'static-pe/provenance.json').read_text(encoding='utf-8')),
                      source_manifest_sha256=sha256(root / 'manifest.json'), source_files=manifest['files'],
                      source_rows=len(rows), pattern_groups=len(groups),
                      repeated_pattern_rows=len(rows) - len(groups),
                      conflicting_pattern_groups=len(conflicting), conflicting_pattern_rows=sum(map(len, conflicting)),
                      label_mapping={'Benign=1': 0, 'Benign=0': 1},
                      group_definition='SHA256 of ordered little-endian float32 predictor values',
                      split_method='StratifiedGroupKFold(5): fold0=test, fold1=validation, folds2-4=train',
                      split_seed=seed, positive_class='malicious (not independently verified ransomware families)',
                      excluded_sources=['incident-history'], excluded_predictors=['FileName', 'md5Hash'])
    result = Dataset(PE_PROFILE, PE_FEATURES, tuple(rows), provenance)
    validate_dataset(result)
    return result
