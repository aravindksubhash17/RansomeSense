"""Real installed applications, restricted to newly generated test workspaces."""
from contextlib import contextmanager,ExitStack
from functools import lru_cache
import hashlib
import json
import os
from pathlib import Path,PureWindowsPath
import random
import shutil
import subprocess
import tempfile
from threading import Event as Flag, Lock, Thread
import time
from uuid import uuid4
import zipfile

from monitor.agent.sampling import no_reparse
from monitor.demo.windows_files import identity,pin_directory

APPLICATIONS={
    'seven_zip':dict(family='archive_utility',paths=['C:/Program Files/7-Zip/7z.exe','C:/Program Files (x86)/AOMEI Partition Assistant/7z.exe'],command='7z'),
    'git_checkout':dict(family='version_control',paths=['C:/Program Files/Git/cmd/git.exe'],command='git'),
    'robocopy':dict(family='file_backup',paths=['C:/Windows/System32/Robocopy.exe'],command='robocopy'),
    'chrome':dict(family='chromium_browser',paths=['C:/Program Files/Google/Chrome/Application/chrome.exe'],command=None),
    'word':dict(family='word_processor',paths=['C:/Program Files/Microsoft Office/root/Office16/WINWORD.EXE'],command=None),
    'excel':dict(family='spreadsheet',paths=['C:/Program Files/Microsoft Office/root/Office16/EXCEL.EXE'],command=None),
}
POWERSHELL=Path(os.environ.get('SystemRoot','C:/Windows'))/'System32/WindowsPowerShell/v1.0/powershell.exe'
RUNNABLE_APPLICATIONS=('seven_zip','git_checkout','robocopy')


def run_command(argv,*,cwd,timeout=30,env=None,max_output_bytes=1024*1024):
    if (not isinstance(argv,list) or not argv or not all(isinstance(a,str) and '\x00' not in a for a in argv)
            or not 0<timeout<=180 or type(max_output_bytes) is not int or not 1<=max_output_bytes<=1024*1024):
        raise ValueError('Invalid bounded command')
    started=time.monotonic()
    flags=subprocess.CREATE_NO_WINDOW if os.name=='nt' else 0
    process=subprocess.Popen(argv,cwd=cwd,env=env,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                             shell=False,creationflags=flags)
    tails=[bytearray(),bytearray()];limit=Flag();mutex=Lock();count=0
    def drain(stream,index):
        nonlocal count
        try:
            while chunk:=stream.read(4096):
                with mutex:
                    count+=len(chunk);tails[index].extend(chunk);del tails[index][:-8192]
                    if count>max_output_bytes:limit.set()
        finally:stream.close()
    readers=[Thread(target=drain,args=(stream,index),daemon=True) for index,stream in enumerate((process.stdout,process.stderr))]
    for reader in readers:reader.start()
    timed_out=False
    while process.poll() is None:
        timed_out=time.monotonic()-started>timeout
        if timed_out or limit.is_set():
            # Only this newly created process and its descendants are targeted.
            if os.name=='nt':
                try:
                    subprocess.run([str(Path(os.environ.get('SystemRoot','C:/Windows'))/'System32/taskkill.exe'),
                                    '/PID',str(process.pid),'/T','/F'],stdin=subprocess.DEVNULL,
                                   stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,creationflags=flags,timeout=10)
                except subprocess.TimeoutExpired:pass
            if process.poll() is None:process.kill()
            process.wait(timeout=10);break
        time.sleep(.01)
    for reader in readers:reader.join(timeout=5)
    return dict(argv=argv,returncode=process.returncode,timed_out=timed_out,output_limit_exceeded=limit.is_set(),
                pipe_drain_incomplete=any(t.is_alive() for t in readers),
                stdout=bytes(tails[0]).decode('utf-8',errors='replace'),stderr=bytes(tails[1]).decode('utf-8',errors='replace'),
                duration_seconds=round(time.monotonic()-started,6))


@lru_cache(maxsize=6)
def program_evidence(application):
    if application not in APPLICATIONS:raise ValueError('Unknown application')
    spec=APPLICATIONS[application]
    candidates=[Path(p) for p in spec['paths']]
    if spec['command'] and shutil.which(spec['command']):candidates.append(Path(shutil.which(spec['command'])))
    path=next((p.resolve() for p in candidates if p.is_file()),None)
    if path is None:return dict(application=application,family=spec['family'],available=False)
    quoted=str(path).replace("'","''")
    version=run_command([str(POWERSHELL),'-NoProfile','-NonInteractive','-Command',
                         f"(Get-Item -LiteralPath '{quoted}').VersionInfo.ProductVersion"],cwd=path.parent,timeout=15)
    with path.open('rb') as stream:sha=hashlib.file_digest(stream,'sha256').hexdigest()
    return dict(application=application,family=spec['family'],available=True,path=str(path),
                version=version['stdout'].strip() or 'unreported',sha256=sha)


def discover():return {name:program_evidence(name) for name in APPLICATIONS}


class AppWorkspace:
    def __init__(self,session):
        self.session=session;self.root=session/'watched';self.state=session/'evidence'
        self.identities={p:identity(p) for p in (session,self.root,self.state,*[self.root/n for n in ('inputs','outputs','working','profile')])}
        self._locked=False

    @classmethod
    def create(cls,parent,*,seed):
        if os.name!='nt':raise ValueError('Application capture requires Windows')
        parent=Path(parent).resolve();parent.mkdir(parents=True,exist_ok=True)
        session=Path(tempfile.mkdtemp(prefix='app-session-',dir=parent)).resolve()
        expected=identity(session)
        with pin_directory(session,expected):
            if session.parent!=parent or not no_reparse(session,session):raise ValueError('Unsafe session root')
            (session/'watched').mkdir();(session/'evidence').mkdir()
            root=session/'watched'
            with pin_directory(root,identity(root)):
                if not no_reparse(root,session):raise ValueError('Unsafe application root')
                for name in ('inputs','outputs','working','profile'):(root/name).mkdir()
            result=cls(session)
            rng=random.Random(seed)
            with result.locked():
                for index in range(16):
                    path=result.path(f'inputs/document-{index:02d}.'+('bin' if index%5==4 else 'txt'))
                    data=rng.randbytes(65536) if index%5==4 else (f'Generated application document {seed} {index}.\n'.encode()*1200)
                    with path.open('xb') as stream:stream.write(data)
                (result.state/'empty-gitconfig').write_text('',encoding='utf-8')
                (result.state/'empty-hooks').mkdir()
                for name in ('temp','home','config'):(result.state/name).mkdir()
                (result.state/'ownership.json').write_text(json.dumps(dict(root=str(result.root))),encoding='utf-8')
            return result

    @contextmanager
    def locked(self):
        if self._locked:raise ValueError('Workspace already locked')
        with ExitStack() as stack:
            for path,expected in self.identities.items():
                if not path.exists() or identity(path)!=expected or not no_reparse(path,self.session):
                    raise ValueError('Workspace identity changed')
                stack.enter_context(pin_directory(path,expected))
                if not no_reparse(path,self.session):raise ValueError('Workspace identity changed')
            self._locked=True
            try:yield self
            finally:self._locked=False

    def path(self,name):
        if not self._locked:raise ValueError('Workspace must be locked')
        if not isinstance(name,str):raise ValueError('Invalid owned path')
        part=PureWindowsPath(name)
        if (part.drive or part.root or '..' in part.parts or ':' in name or '\x00' in name
                or len(part.parts)<2 or part.parts[0] not in {'inputs','outputs','working','profile'}):
            raise ValueError('Path must stay in the owned workspace')
        path=self.root/Path(*part.parts)
        parent=path.parent
        while not parent.exists():parent=parent.parent
        if not no_reparse(parent,self.root) or not path.resolve().is_relative_to(self.root):raise ValueError('Unsafe owned path')
        if path.exists() and (not no_reparse(path,self.root) or path.is_file() and path.stat().st_nlink!=1):
            raise ValueError('Unsafe linked application file')
        return path

    def validate(self):
        if not self._locked:raise ValueError('Workspace must be locked')
        for path,expected in self.identities.items():
            if identity(path)!=expected or not no_reparse(path,self.session):raise ValueError('Workspace identity changed')
        for path in self.root.rglob('*'):
            if not no_reparse(path,self.root) or path.is_file() and path.stat().st_nlink!=1:
                raise ValueError('Linked application workspace entry')

    def write_text_evidence(self,name,text):
        if not self._locked or Path(name).name!=name:raise ValueError('Evidence requires locked owned workspace')
        if identity(self.state)!=self.identities[self.state] or not no_reparse(self.state,self.session):
            raise ValueError('Evidence directory identity changed')
        temporary=self.state/f'.audit-{uuid4().hex}.tmp'
        with temporary.open('x',encoding='utf-8') as stream:stream.write(text)
        # Replaces the directory entry itself; does not follow an existing file link.
        os.replace(temporary,self.state/name)

    def write_evidence(self,name,value):
        self.write_text_evidence(name,json.dumps(value,indent=2,allow_nan=False)+'\n')


def _git_environment(workspace):
    env={k:v for k,v in os.environ.items() if k.upper() in
         {'SYSTEMROOT','SYSTEMDRIVE','WINDIR','COMSPEC','PATHEXT','PATH','NUMBER_OF_PROCESSORS','PROCESSOR_ARCHITECTURE'}}
    env.update(TEMP=str(workspace.state/'temp'),TMP=str(workspace.state/'temp'),HOME=str(workspace.state/'home'),
               USERPROFILE=str(workspace.state/'home'),APPDATA=str(workspace.state/'config'),
               LOCALAPPDATA=str(workspace.state/'config'),XDG_CONFIG_HOME=str(workspace.state/'config'))
    env.update(GIT_CONFIG_NOSYSTEM='1',GIT_CONFIG_GLOBAL=str(workspace.state/'empty-gitconfig'),
               GIT_CONFIG_SYSTEM=str(workspace.state/'empty-gitconfig'),GIT_TERMINAL_PROMPT='0',
               GIT_AUTHOR_NAME='Dataset fixture',GIT_COMMITTER_NAME='Dataset fixture',
               GIT_AUTHOR_EMAIL='fixture@example.invalid',GIT_COMMITTER_EMAIL='fixture@example.invalid')
    return env


def _git_command(workspace,*args):
    return [program_evidence('git_checkout')['path'],'-c',f'core.hooksPath={workspace.state/"empty-hooks"}',
            '-c','core.fsmonitor=false',*args]


def prepare_application(workspace,application):
    workspace.validate()
    if application not in APPLICATIONS:raise ValueError('Unknown application')
    if not program_evidence(application)['available']:raise ValueError(f'Application unavailable: {application}')
    if application!='git_checkout':return
    repository=workspace.root/'working'
    if (repository/'.git').exists():raise FileExistsError(repository/'.git')
    env=_git_environment(workspace)
    preparation=[]
    def command(*args):
        result=run_command(_git_command(workspace,*args),cwd=repository,env=env)
        preparation.append(result);workspace.write_evidence('preparation-progress.json',preparation)
        if result['returncode']!=0 or result['timed_out'] or result.get('output_limit_exceeded') or result.get('pipe_drain_incomplete'):
            raise RuntimeError(f'Git fixture preparation failed: {result["stderr"]}')
    command('init','--initial-branch=main')
    for revision in range(2):
        for index in range(16):
            workspace.path(f'working/source-{index:02d}.txt').write_text((f'Fixture revision {revision}, generated source {index}.\n')*200,encoding='utf-8',newline='\n')
        command('add','--all');command('commit','-m',f'Generated fixture revision {revision}')
        command('tag',f'fixture-{revision}')


def _hash(path):
    with path.open('rb') as stream:return hashlib.file_digest(stream,'sha256').hexdigest()


def _verify_files(workspace,directory,expected):
    files=[]
    for name,expected_hash in expected.items():
        path=workspace.path((directory/name).relative_to(workspace.root).as_posix())
        if not path.is_file() or _hash(path)!=expected_hash:raise ValueError('Application did not produce expected file content')
        files.append(dict(path=path.relative_to(workspace.root).as_posix(),sha256=expected_hash))
    return files


def run_application(workspace,application,*,active_seconds=40,rounds=6):
    if application not in APPLICATIONS:raise ValueError('Unknown application')
    if application not in RUNNABLE_APPLICATIONS:raise ValueError('Application runner unavailable: isolated process ownership is not verified')
    if (type(active_seconds) not in (int,float) or not 0<=active_seconds<=120
            or type(rounds) is not int or not 1<=rounds<=12):raise ValueError('Invalid application workload bounds')
    workspace.validate()
    # Validate all destinations before even a read-only version subprocess runs.
    for index in range(rounds):
        names=([f'outputs/archive-{index}.zip',f'outputs/unpacked-{index}'] if application=='seven_zip'
               else [f'outputs/backup-{index}'] if application=='robocopy' else [])
        for name in names:
            if workspace.path(name).exists():raise FileExistsError(workspace.path(name))
    program=program_evidence(application)
    if not program['available']:raise ValueError(f'Application unavailable: {application}')
    commands=[];actions=0;started=time.monotonic()
    result=dict(application=application,family=APPLICATIONS[application]['family'],program=program,
                success=False,actions=0,commands=commands,generated_files_only=True,
                rounds_requested=rounds,rounds_completed=0,round_evidence=[])
    def checkpoint():workspace.write_evidence('application-progress.json',result)
    checkpoint();env=_git_environment(workspace)
    expected={p.name:_hash(p) for p in (workspace.root/'inputs').iterdir() if p.is_file()}
    with ExitStack() as stack:
        # Existing Git directories and every newly created output directory stay pinned.
        for directory in sorted((workspace.root/'working').rglob('*')):
            if directory.is_dir():stack.enter_context(pin_directory(directory,identity(directory)))
        for index in range(rounds):
            workspace.validate();steps=[]
            if application=='seven_zip':
                archive=workspace.path(f'outputs/archive-{index}.zip');destination=workspace.path(f'outputs/unpacked-{index}')
                if archive.exists() or destination.exists():raise FileExistsError(archive)
                destination.mkdir()
                stack.enter_context(pin_directory(destination,identity(destination)))
                steps=[[program['path'],'a','-tzip',str(archive),str(workspace.root/'inputs'/'*'),'-bb0','-bso0'],
                       [program['path'],'x',str(archive),f'-o{destination}','-y','-bb0','-bso0']]
            elif application=='robocopy':
                destination=workspace.path(f'outputs/backup-{index}')
                if destination.exists():raise FileExistsError(destination)
                destination.mkdir()
                stack.enter_context(pin_directory(destination,identity(destination)))
                steps=[[program['path'],str(workspace.root/'inputs'),str(destination),'/E','/XJ','/R:0','/W:0','/COPY:DAT','/DCOPY:T','/NFL','/NDL']]
            elif application=='git_checkout':
                steps=[_git_command(workspace,'checkout','--detach',f'fixture-{index%2}'),_git_command(workspace,'repack','-a','-d')]
            for argv in steps:
                outcome=run_command(argv,cwd=workspace.root/'working' if application=='git_checkout' else workspace.root,
                                    env=env,timeout=25)
                commands.append(outcome)
                accepted=1<=outcome['returncode']<=7 if application=='robocopy' else outcome['returncode']==0
                if not accepted or outcome['timed_out'] or outcome.get('output_limit_exceeded') or outcome.get('pipe_drain_incomplete'):
                    checkpoint();return result
                actions+=1;result['actions']=actions;checkpoint()
            if application=='seven_zip':
                with zipfile.ZipFile(archive) as opened:
                    if set(opened.namelist())!=set(expected) or opened.testzip() is not None:raise ValueError('Archive validation failed')
                files=_verify_files(workspace,destination,expected)
                files.append(dict(path=archive.relative_to(workspace.root).as_posix(),sha256=_hash(archive)))
            elif application=='robocopy':files=_verify_files(workspace,destination,expected)
            else:
                revision={f'source-{n:02d}.txt':hashlib.sha256((f'Fixture revision {index%2}, generated source {n}.\n'*200).encode()).hexdigest() for n in range(16)}
                files=_verify_files(workspace,workspace.root/'working',revision)
            result['round_evidence'].append(dict(index=index,verified=True,files=files))
            result['rounds_completed']+=1;checkpoint()
            delay=started+active_seconds*(index+1)/rounds-time.monotonic()
            if delay>0:time.sleep(delay)
    result.update(success=actions>0,actions=actions)
    checkpoint()
    return result
