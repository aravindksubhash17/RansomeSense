import csv
from dataclasses import replace
import hashlib
import json

import pytest

from monitor.ml.benchmark_data import (PE_FEATURES, PE_PROFILE, Dataset, Example,
                                       load_pe, pattern_key, validate_dataset)


def pe_package(tmp_path, mutate=None):
    root = tmp_path / 'source'
    directory = root / 'static-pe'
    directory.mkdir(parents=True)
    rows = []
    for i in range(80):
        values = [332, i, 0, 0, 4, 0, 0, 8192, 8, 0, 3, 1048576, 34112, 672, 0]
        rows.append([f'{i}.exe', f'{i:032x}', *values, i % 2])
    # Different files with identical predictor patterns and conflicting labels.
    rows.append(['repeat.exe', f'{80:032x}', *rows[0][2:-1], 1])
    if mutate:
        mutate(rows)
    with (directory / 'data_file.csv').open('w', newline='', encoding='utf-8') as stream:
        writer = csv.writer(stream)
        writer.writerow(['FileName', 'md5Hash', *PE_FEATURES, 'Benign'])
        writer.writerows(rows)
    (directory / 'provenance.json').write_text(json.dumps({'dataset': 'fixture', 'dataset_version': 1}))
    files = {p.relative_to(root).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
             for p in root.rglob('*') if p.is_file()}
    (root / 'manifest.json').write_text(json.dumps({'package_version': 1, 'files': files}))
    return root


def test_pe_inverts_labels_excludes_ids_and_keeps_conflicts_together(tmp_path, ml_dependencies):
    data = load_pe(pe_package(tmp_path))
    assert data.profile == PE_PROFILE
    assert data.rows[0].label == 1  # Source Benign=0 means malicious.
    assert data.rows[1].label == 0
    assert len(data.rows) == 81
    assert data.rows[0].features[1] == 0
    assert len(data.feature_names) == 15
    assert 'md5Hash' not in data.feature_names and 'FileName' not in data.feature_names
    assert data.rows[0].group == data.rows[-1].group
    assert data.rows[0].partition == data.rows[-1].partition
    assert data.provenance['conflicting_pattern_groups'] == 1
    assert data.provenance['conflicting_pattern_rows'] == 2
    assert validate_dataset(data)
    assert [r.partition for r in data.rows] == [r.partition for r in load_pe(tmp_path / 'source').rows]


def test_pattern_grouping_uses_actual_float32_model_inputs():
    assert pattern_key([16777216]) == pattern_key([16777217])
    assert pattern_key([16777216]) != pattern_key([16777218])
    with pytest.raises(ValueError):
        pattern_key([1e300])


@pytest.mark.parametrize('column,value', [(2, 'NaN'), (2, '-1'), (2, '1.5'), (17, '2'), (1, 'bad-hash')])
def test_pe_rejects_invalid_training_values(tmp_path, ml_dependencies, column, value):
    root = pe_package(tmp_path, lambda rows: rows[0].__setitem__(column, value))
    with pytest.raises(ValueError):
        load_pe(root)


def test_pe_rejects_repeated_file_ids_even_with_valid_features(tmp_path, ml_dependencies):
    root = pe_package(tmp_path, lambda rows: rows[1].__setitem__(1, rows[0][1]))
    with pytest.raises(ValueError, match='duplicate'):
        load_pe(root)


def test_source_hash_and_inventory_are_checked_before_training(tmp_path, ml_dependencies):
    root = pe_package(tmp_path)
    path = root / 'static-pe/data_file.csv'
    original = path.read_bytes()
    path.write_bytes(original + b'\n')
    with pytest.raises(ValueError, match='hash'):
        load_pe(root)
    path.write_bytes(original)
    (root / 'unexpected.txt').write_text('unrecorded')
    with pytest.raises(ValueError, match='inventory'):
        load_pe(root)


def test_group_cannot_cross_partitions_or_use_wrong_profile(tmp_path, ml_dependencies):
    data = load_pe(pe_package(tmp_path))
    rows = list(data.rows)
    rows[-1] = replace(rows[-1], partition='test' if rows[0].partition != 'test' else 'train')
    with pytest.raises(ValueError, match='partitions'):
        validate_dataset(replace(data, rows=tuple(rows)))
    with pytest.raises(ValueError, match='profile'):
        validate_dataset(replace(data, profile='sentinel_collector_v1'))
