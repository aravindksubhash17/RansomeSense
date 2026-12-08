import argparse
import json
import os
from pathlib import Path
import time
from monitor.contracts import utcnow
from monitor.demo.fixtures import create_demo,validate_demo
from monitor.agent.sampling import no_reparse,final_handle_path
from contextlib import ExitStack
from monitor.demo.windows_files import pin_directory,pin_file,rename_pinned

def run_scenario(root,scenario):
    root=Path(root).absolute()
    manifest=validate_demo(root)
    if scenario not in {'benign','burst'}:raise ValueError('Unknown scenario')
    files=[root/name for name in manifest['files']]
    for path in files:
        if not path.is_file() or not no_reparse(path,root) or path.stat().st_nlink!=1:
            raise ValueError('Fixture missing or replaced; generate a new demo')
        if path.with_suffix('.demo').exists():
            raise ValueError('Destination already exists; generate a new demo')
    with ExitStack() as stack:
        stack.enter_context(pin_directory(root,manifest['root_identity']))
        handles=[]
        for path in files:
            # Startup sampling can briefly deny our delete-capable handle.
            # Retry acquisition only; pin_file still verifies identity and
            # excludes other writers/renamers before any workload mutation.
            for attempt in range(51):
                try:
                    handle=stack.enter_context(pin_file(path,manifest['identities'][path.name]))
                    break
                except OSError as exc:
                    if getattr(exc,'winerror',None) not in (32,33) or attempt==50:
                        raise
                    time.sleep(.02)
            handles.append(handle)
        for path,file in zip(files,handles):
            if final_handle_path(file)!=path:
                raise ValueError('Fixture path changed')
        started=utcnow()
        if scenario=='benign':
            for file in handles[:5]:
                file.write(b'Ordinary document edit.\n')
                time.sleep(.2)
            operations=5
        else:
            for path,file in zip(files,handles):
                rename_pinned(file,path.with_suffix('.demo'))
            operations=60
    return dict(scenario=scenario,started_at=started.isoformat(),finished_at=utcnow().isoformat(),operations=operations,
                description='Harmless generated file workload; not ransomware ground truth')

def main():
    parser=argparse.ArgumentParser(description='Disposable file workload demo')
    sub=parser.add_subparsers(dest='command',required=True)
    create=sub.add_parser('create');create.add_argument('--parent',type=Path,default=Path('runtime/demos'))
    run=sub.add_parser('run');run.add_argument('--root',type=Path,required=True);run.add_argument('--scenario',choices=['benign','burst'],required=True);run.add_argument('--report',type=Path)
    args=parser.parse_args()
    if args.command=='create':print(create_demo(args.parent))
    else:
        report=run_scenario(args.root,args.scenario)
        if args.report:
            args.report.parent.mkdir(parents=True,exist_ok=True)
            args.report.write_text(json.dumps(report,indent=2))
        print(json.dumps(report,indent=2))

if __name__=='__main__':main()
