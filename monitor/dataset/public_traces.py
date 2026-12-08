"""Bounded REPROD text inspection. Output is external evidence, never native training events."""
import argparse
import hashlib
import json
from pathlib import Path
import re

MAX_BYTES=5*1024*1024
STATEMENT=re.compile(r'^"([0-9a-f]+)"(?: -> "([0-9a-f]+)")? \[label="(.*)" (?:shape|color)=')
FIELD=re.compile(r'(?:^|\\n)([A-Za-z][A-Za-z0-9_]*):')


def parse_reprod(text):
    """Preserve original graph/API semantics, timestamp strings and unknown action labels."""
    if not isinstance(text,str) or len(text)>MAX_BYTES or len(text.encode('utf-8'))>MAX_BYTES:
        raise ValueError('Public text exceeds bounded parser size')
    nodes={};edges=[]
    for number,original in enumerate(text.splitlines(),1):
        line=original.strip()
        if not line.startswith('"'):
            if line and not (line.startswith(('digraph ','graph ','rankdir=','node [','edge [')) or line=='}'):
                raise ValueError(f'Unsupported DOT statement at line {number}')
            continue
        match=STATEMENT.match(line)
        if match is None:raise ValueError(f'Unsupported DOT statement at line {number}')
        start,end,label=match.groups();matches=list(FIELD.finditer(label));fields={}
        for index,field in enumerate(matches):
            if field[1] in fields:raise ValueError('Duplicate graph field')
            fields[field[1]]=label[field.end():matches[index+1].start() if index+1<len(matches) else len(label)]
        if end:edges.append(dict(start=start,end=end,line=number,fields=fields))
        else:
            if start in nodes:raise ValueError('Duplicate graph node')
            nodes[start]=fields
    if not nodes or not edges:raise ValueError('No graph evidence')
    result=[]
    for edge in edges:
        if edge['start'] not in nodes or edge['end'] not in nodes:raise ValueError('Unknown graph endpoint')
        ends=[nodes[edge['start']],nodes[edge['end']]]
        files=[n for n in ends if n.get('type')=='Artifact' and (n.get('class')=='File System' or n.get('subtype')=='file')]
        if not files:continue
        fields=edge['fields']
        if not all(n.get('path') for n in files) or not all(fields.get(k) for k in ('operation','datetime','time')):
            raise ValueError('File graph edge lacks original path/operation/time')
        result.append(dict(source_kind='public_procmon_graph',feature_profile='reprod_graph_v1',
                           native_training_eligible=False,attack_label=None,source_line=edge['line'],
                           operation=fields['operation'],detail=fields.get('detail'),
                           original_datetime=fields['datetime'],original_time=fields['time'],timezone=None,
                           file_paths=[n['path'] for n in files],
                           processes=[dict(name=n.get('name'),pid=n.get('pid')) for n in ends if n.get('type')=='Process'],
                           graph_edge=dict(start=edge['start'],end=edge['end'],fields=fields)))
    return result


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--input',type=Path,required=True);parser.add_argument('--sha256',required=True)
    parser.add_argument('--output',type=Path,required=True);args=parser.parse_args()
    with args.input.open('rb') as stream:raw=stream.read(MAX_BYTES+1)
    if len(raw)>MAX_BYTES:raise ValueError('Public text exceeds bounded parser size')
    if hashlib.sha256(raw).hexdigest()!=args.sha256:raise ValueError('Public source hash mismatch')
    rows=parse_reprod(raw.decode('utf-8'))
    # Exclusive creation prevents accidentally replacing previous evidence.
    with args.output.open('x',encoding='utf-8') as stream:
        for row in rows:stream.write(json.dumps(row,allow_nan=False)+'\n')
    print(json.dumps(dict(external_file_edges=len(rows),native_training_admitted=False,source_sha256=args.sha256)))


if __name__=='__main__':main()
