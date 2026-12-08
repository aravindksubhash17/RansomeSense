import csv
import hashlib
import json

import pytest


HEADER = ('time major_opr minor_opr process_name pid tid parent_pid buffer_length '
          'entropy_bit_based entropy_byte_based file_name is_rename is_delete file_size offset').split()
BASE = 133349234200000000


def write_trace(path, rows):
    with path.open('w', newline='', encoding='utf-8') as out:
        writer = csv.writer(out, delimiter='\t')
        writer.writerow(HEADER)
        for changes in rows:
            row = dict.fromkeys(HEADER, '0')
            row.update(time=str(BASE), major_opr='IRP_MJ_WRITE', file_name=r'C:\docs\one.txt', buffer_length='32')
            row.update(changes)
            writer.writerow([row[k] for k in HEADER])
    return path


def test_irp_mapping_excludes_open_reads_and_entropy(tmp_path):
    from monitor.ml.data import read_trace, FEATURE_NAMES
    path = write_trace(tmp_path/'a.txt', [
        {}, {'file_name':r'c:\DOCS\ONE.txt'},
        {'major_opr':'IRP_MJ_CREATE','file_name':r'C:\docs\not-created.txt'},
        {'major_opr':'IRP_MJ_READ','entropy_byte_based':'8'},
        {'major_opr':'IRP_MJ_SET_INFORMATION','is_rename':'1','file_name':r'C:\other\two.txt'},
        {'major_opr':'IRP_MJ_SET_INFORMATION','is_delete':'1'},
        {'buffer_length':'0'},
    ])
    samples = read_trace(path, 'capture-a', 1)
    assert len(samples) == 1
    assert dict(zip(FEATURE_NAMES, samples[0].features)) == dict(
        modified=2, renamed=1, deleted=1, modified_files=1,
        renamed_files=1, deleted_files=1, unique_files=2, directories=2)
    assert samples[0].group_id == 'capture-a'
    assert samples[0].label == 1


def test_windows_use_integer_filetime_and_accept_out_of_order_rows(tmp_path):
    from monitor.ml.data import read_trace
    path = write_trace(tmp_path/'a.txt', [
        {'time':str(BASE+100_000_000)}, {'time':str(BASE+99_999_999)},
        {'time':str(BASE)},
    ])
    samples = read_trace(path, 'a', 0)
    assert [s.window for s in samples] == [BASE//100_000_000, BASE//100_000_000+1]
    assert [s.features[0] for s in samples] == [2, 1]


@pytest.mark.parametrize('bad', [{'time':'nan'}, {'time':'-1'}, {'is_rename':'2'},
                                {'buffer_length':'-1'}, {'file_name':''}])
def test_bad_mutation_records_fail_with_location(tmp_path, bad):
    from monitor.ml.data import read_trace
    path = write_trace(tmp_path/'bad.txt', [bad])
    with pytest.raises(ValueError, match='bad.txt:2'):
        read_trace(path, 'bad', 1)


def test_manifest_rejects_tampering_duplicate_content_and_path_escape(tmp_path):
    from monitor.ml.data import load_dataset
    trace = write_trace(tmp_path/'one.txt', [{}])
    entry = dict(path='one.txt', group_id='one', label=0, bytes=trace.stat().st_size,
                 sha256=hashlib.sha256(trace.read_bytes()).hexdigest(), source_url='https://example.org/one.txt')
    manifest = tmp_path/'manifest.json'
    def put(entries):
        manifest.write_text(json.dumps(dict(schema_version=1, entries=entries)))
    put([dict(entry, sha256='0'*64)])
    with pytest.raises(ValueError, match='SHA-256'):
        load_dataset(manifest)
    put([entry, dict(entry,group_id='duplicate')])
    with pytest.raises(ValueError, match='Duplicate capture'):
        load_dataset(manifest)
    put([dict(entry,path='../outside.txt')])
    with pytest.raises(ValueError, match='outside'):
        load_dataset(manifest)
    put([entry])
    samples, provenance = load_dataset(manifest)
    assert len(samples) == 1
    assert provenance['entries'][0]['sha256'] == entry['sha256']


def test_split_is_capture_disjoint_stratified_and_reproducible():
    from monitor.ml.data import Sample, split_captures
    rows = [Sample(f'{label}-{group}', label, window, (window+1,)*8)
            for label in (0, 1) for group in range(10) for window in range(3)]
    split = split_captures(rows, seed=7)
    assert split == split_captures(rows, seed=7)
    group_sets = [{rows[i].group_id for i in split[k]} for k in ('train','validation','test')]
    assert [len(s) for s in group_sets] == [12,4,4]
    assert not (group_sets[0]&group_sets[1] or group_sets[1]&group_sets[2] or group_sets[0]&group_sets[2])
    assert sorted(sum(split.values(), [])) == list(range(len(rows)))
    assert all({rows[i].label for i in indices} == {0,1} for indices in split.values())


def test_split_rejects_conflicting_group_labels_and_insufficient_captures():
    from monitor.ml.data import Sample, split_captures
    with pytest.raises(ValueError, match='conflicting'):
        split_captures([Sample('same',0,0,(0,)*8),Sample('same',1,1,(0,)*8)],seed=7)
    with pytest.raises(ValueError, match='three'):
        split_captures([Sample(str(i),i%2,0,(0,)*8) for i in range(4)],seed=7)


def test_small_research_subset_keeps_four_captures_disjoint():
    from monitor.ml.data import Sample, split_captures
    rows = [Sample(f'{label}-{i}',label,0,(1,)*8) for label in (0,1) for i in range(4)]
    parts = split_captures(rows,seed=7)
    assert {k:len(v) for k,v in parts.items()} == {'train':4,'validation':2,'test':2}
    assert all({rows[i].label for i in v} == {0,1} for v in parts.values())


def test_headerless_capture_fragments_merge_before_window_features(tmp_path):
    from monitor.ml.data import load_dataset
    a = write_trace(tmp_path/'part1.txt', [{}])
    b = write_trace(tmp_path/'part2.txt', [{}, {'file_name':r'C:\docs\two.txt'}])
    b.write_text('\n'.join(b.read_text().splitlines()[1:])+'\n')
    entries = [dict(path=p.name,group_id='benign/application-session',label=0,
                    bytes=p.stat().st_size,sha256=hashlib.sha256(p.read_bytes()).hexdigest()) for p in (a,b)]
    manifest = tmp_path/'manifest.json'
    manifest.write_text(json.dumps(dict(schema_version=1,entries=entries)))
    rows, provenance = load_dataset(manifest)
    assert len(rows) == 1
    assert rows[0].features == (3,0,0,2,0,0,2,1)
    assert provenance['captures'] == [dict(group_id='benign/application-session',label=0,active_windows=1)]


def test_concatenated_logs_accept_exact_repeated_headers(tmp_path):
    from monitor.ml.data import read_trace
    p = write_trace(tmp_path/'combined.txt', [{}])
    p.write_text(p.read_text()+p.read_text())
    rows = read_trace(p,'one-application',0)
    assert len(rows) == 1
    assert rows[0].features[0] == 2
