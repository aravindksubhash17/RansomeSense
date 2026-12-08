"""Read-only schema/count audit of the single acquired REPROD DOT text member."""
from collections import Counter
from datetime import datetime
import hashlib
import json
from pathlib import Path
import re

BASE = Path(__file__).resolve().parent
source = json.loads((BASE / 'reprod-sample/source-metadata.json').read_text())
sample = BASE / 'reprod-sample/sample.dot.txt'
raw = sample.read_bytes()
text = raw.decode('utf-8')
expected_hash = source['selected']['sha256']
assert hashlib.sha256(raw).hexdigest() == expected_hash

nodes = {}
edges = []
unparsed = []
pattern = re.compile(r'^"([0-9a-f]+)"(?: -> "([0-9a-f]+)")? \[label="(.*)" (?:shape|color)=')
fields_pattern = re.compile(r'(?:^|\\n)([A-Za-z][A-Za-z0-9_]*):')
for number, line in enumerate(text.splitlines(), 1):
    if not line.startswith('"'):
        continue
    match = pattern.match(line)
    if not match:
        unparsed.append(number)
        continue
    start, end, label = match.groups()
    field_matches = list(fields_pattern.finditer(label))
    fields = {m[1]: label[m.end():field_matches[i + 1].start() if i + 1 < len(field_matches) else len(label)]
              for i, m in enumerate(field_matches)}
    if end:
        edges.append({'from': start, 'to': end, 'line': number, **fields})
    else:
        nodes[start] = {'line': number, **fields}

label_hash = source['selected']['malware_sha256_label']
processes = {key: value for key, value in nodes.items() if value.get('type') == 'Process'}
sample_processes = {key: value for key, value in processes.items() if value.get('name') == label_hash + '.exe'}
file_nodes = {key: value for key, value in nodes.items()
              if value.get('type') == 'Artifact' and (value.get('class') == 'File System' or value.get('subtype') == 'file')}
file_edges = [e for e in edges if e['from'] in file_nodes or e['to'] in file_nodes]
sample_edges = [e for e in edges if e['from'] in sample_processes or e['to'] in sample_processes]
sample_file_edges = [e for e in file_edges if e['from'] in sample_processes or e['to'] in sample_processes]
sample_pids = {p['pid'] for p in sample_processes.values()}
candidate_children = {key: value for key, value in processes.items() if value.get('ppid') in sample_pids}
child_file_edges = [e for e in file_edges if e['from'] in candidate_children or e['to'] in candidate_children]
count_ops = lambda records: dict(Counter(e.get('operation', '<missing>') for e in records).most_common())

def endpoint_names(edge):
    return [processes[n].get('name') for n in (edge['from'], edge['to']) if n in processes]

def file_paths(edge):
    return [file_nodes[n].get('path') for n in (edge['from'], edge['to']) if n in file_nodes]

def time_key(edge):
    date = datetime.strptime(edge['datetime'].split(' ', 1)[0], '%m/%d/%Y').date()
    m = re.fullmatch(r'(\d{1,2}):(\d{2}):(\d{2})(?:\.(\d+))? (AM|PM)', edge['time'])
    if not m:
        return None
    hour, minute, second = map(int, m.group(1, 2, 3))
    hour = hour % 12 + (12 if m[5] == 'PM' else 0)
    fraction = int((m[4] or '').ljust(7, '0'))
    return (date.toordinal(), hour, minute, second, fraction)

times = [(time_key(e), e) for e in edges if e.get('datetime') and e.get('time')]
times = [(k, e) for k, e in times if k is not None]
minimum, maximum = (min(times, key=lambda item: item[0]), max(times, key=lambda item: item[0]))

examples = []
for operation in ['CreateFile', 'WriteFile', 'ReadFile', 'SetRenameInformationFile', 'SetDispositionInformationFile']:
    candidates = [e for e in sample_file_edges if e.get('operation') == operation]
    for e in candidates[:1]:
        examples.append({'line': e['line'], 'operation': operation, 'datetime': e.get('datetime'),
                         'time': e.get('time'), 'detail': e.get('detail'),
                         'process_names': endpoint_names(e), 'file_paths': file_paths(e)})

stats = {
    'file': str(sample), 'sha256_verified': expected_hash, 'bytes': len(raw),
    'lines': len(text.splitlines()), 'unparsed_statement_lines': unparsed,
    'nodes': len(nodes), 'node_types': dict(Counter(n.get('type', '<missing>') for n in nodes.values())),
    'artifact_classes': dict(Counter(n.get('class', n.get('subtype', '<missing>')) for n in nodes.values() if n.get('type') == 'Artifact')),
    'edges': len(edges), 'edge_types': dict(Counter(e.get('type') for e in edges)),
    'node_field_names': sorted({key for n in nodes.values() for key in n} - {'line'}),
    'edge_field_names': sorted({key for e in edges for key in e} - {'from', 'to', 'line'}),
    'operations_all_edges': count_ops(edges), 'file_artifact_nodes': len(file_nodes),
    'file_edges': len(file_edges), 'operations_file_edges': count_ops(file_edges),
    'file_edges_with_resolved_path': sum(bool(file_paths(e)) and all(file_paths(e)) for e in file_edges),
    'process_nodes': len(processes), 'process_names': dict(Counter(n.get('name') for n in processes.values())),
    'sample_process_nodes': sample_processes,
    'sample_process_incident_edges': len(sample_edges),
    'sample_process_incident_file_edges': len(sample_file_edges),
    'operations_sample_process_file_edges': count_ops(sample_file_edges),
    'sample_process_write_paths': dict(Counter(path for e in sample_file_edges if e.get('operation') == 'WriteFile' for path in file_paths(e))),
    'candidate_child_process_nodes_by_ppid': candidate_children,
    'candidate_child_file_edges': len(child_file_edges),
    'candidate_child_file_operations': count_ops(child_file_edges),
    'all_write_paths': dict(Counter(path for e in file_edges if e.get('operation') == 'WriteFile' for path in file_paths(e))),
    'other_process_incident_file_edges': len(file_edges) - len(sample_file_edges),
    'all_edges_with_datetime_and_time': len(times),
    'file_edges_with_datetime_and_time': sum(bool(e.get('datetime') and e.get('time')) for e in file_edges),
    'minimum_time': {'datetime': minimum[1]['datetime'], 'time': minimum[1]['time']},
    'maximum_time': {'datetime': maximum[1]['datetime'], 'time': maximum[1]['time']},
    'edges_in_file_order_are_chronological': all(times[i - 1][0] <= times[i][0] for i in range(1, len(times))),
    'operation_examples': examples,
}
(BASE / 'reprod-sample/schema-audit.json').write_text(json.dumps(stats, indent=2), encoding='utf-8')
report = {
    'source': 'REPROD v1: ProcMon/SPADE provenance graph',
    'record_url': source['record_url'], 'license': source['license'],
    'source_url': source['source_url'], 'archive_member': source['selected']['member'],
    'archive_published_md5': source['archive_published_md5'],
    'full_archive_hash_verified': False,
    'sample_sha256': expected_hash, 'sample_sha256_verified_locally': True,
    'sample_bytes': len(raw), 'network_bytes': source['network_bytes'],
    'malware_specimen_sha256_from_filename': label_hash,
    'compatibility_tier': 'B_external_proxy_only',
    'native_training_admitted': False, 'native_real_ransomware_accuracy_supported': False,
    'labels': {
        'available_granularity': 'source-asserted ransomware-tagged specimen execution/run',
        'family_label': None, 'per_edge_attack_label': None,
        'document_encryption_verified': False,
        'rule': 'Do not label every edge malicious. Process attribution is not action-level ground truth.',
    },
    'observed': {
        'nodes': len(nodes), 'process_nodes': len(processes), 'edges': len(edges),
        'file_artifact_nodes': len(file_nodes), 'file_edges': len(file_edges),
        'file_edges_with_resolved_paths_and_original_time': sum(bool(file_paths(e)) and bool(e.get('datetime') and e.get('time')) for e in file_edges),
        'file_operation_counts': count_ops(file_edges),
        'sample_process_pid': next(iter(sample_pids)),
        'sample_process_file_edges': len(sample_file_edges),
        'other_file_edges': len(file_edges) - len(sample_file_edges),
        'sample_process_write_paths': stats['sample_process_write_paths'],
        'candidate_child_processes_by_ppid': [dict(name=p['name'], pid=p['pid'], ppid=p['ppid']) for p in candidate_children.values()],
        'candidate_child_file_edges': len(child_file_edges),
        'includes_background_associated_process_names': True,
        'background_name_examples': ['MicrosoftEdgeUpdate.exe', 'svchost.exe', 'VBoxService.exe', 'Procmon.exe'],
        'background_name_caveat': 'Names and publisher metadata do not independently certify benign status.',
        'timestamp_range_verbatim': [stats['minimum_time'], stats['maximum_time']],
        'timestamp_timezone_present': False, 'dot_order_is_chronological': False,
        'rename_or_delete_operations_present': any('Rename' in e.get('operation', '') or 'Disposition' in e.get('operation', '') or 'Delete' in e.get('operation', '') for e in file_edges),
        'entropy_or_per_file_baseline_fields_present': False,
        'universal_is_directory_field_present': False,
        'file_contents_present': False,
    },
    'native_mapping_limitations': [
        'ProcMon calls and inferred graph relations are not filesystem notification events.',
        'CreateFile is an API operation; only this observed record specifically says OpenResult: Created.',
        'WriteFile calls include byte offsets/lengths and cannot be counted one-for-one as watchdog modified events.',
        'There are no paired rename events, notification receipt timestamps, directory flags or 64-KiB prefix entropy/baseline samples.',
        'The acquired graph has mixed process activity and graph transformation may omit events.',
        'The observed sample process writes an executable; this sample does not establish document-encryption coverage.',
    ],
    'safe_use': 'Keep original text and provenance separate; use for parser/schema tests or clearly named external analysis. A replay is not a native malware capture.',
    'detailed_audit_relative_path': 'reprod-sample/schema-audit.json',
}
(BASE / 'reprod-compatibility-report.json').write_text(json.dumps(report, indent=2), encoding='utf-8')
print(json.dumps(report, indent=2))
