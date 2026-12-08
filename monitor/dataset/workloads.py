"""Bounded file workloads on fresh, identity-checked disposable Windows fixtures."""
from contextlib import contextmanager, ExitStack
import ctypes
import io
import os
from pathlib import Path, PureWindowsPath
import random
import tempfile
import time
import zipfile

from monitor.agent.sampling import final_handle_path, no_reparse
from monitor.demo.windows_files import identity, kernel_api, pin_directory, pin_file, rename_pinned
from .schema import SCENARIOS


class Fixture:
    def __init__(self, root):
        self.root = root
        self.root_identity = identity(root)
        self.directories = {f'set-{i}':identity(root/f'set-{i}') for i in range(4)}
        self.identities = {}
        self.originals = []
        self._locked = False

    @classmethod
    def create(cls, parent, *, seed, count=48):
        if os.name!='nt':
            raise ValueError('Guarded dataset workloads require Windows')
        if type(count) is not int or not 8<=count<=100:
            raise ValueError('Fixture count must be between 8 and 100')
        parent = Path(parent).resolve()
        parent.mkdir(parents=True,exist_ok=True)
        root = Path(tempfile.mkdtemp(prefix='sentinel-capture-',dir=parent)).resolve()
        if root.parent!=parent or not no_reparse(root,root):
            raise ValueError('Unsafe generated fixture root')
        expected=identity(root)
        with pin_directory(root,expected):
            if not no_reparse(root,root) or identity(root)!=expected:
                raise ValueError('Unsafe generated fixture root')
            for i in range(4):
                (root/f'set-{i}').mkdir()
            result=cls(root)
            rng=random.Random(seed)
            with result.locked():
                for i in range(count):
                    size=rng.choice([4096,8192,16384]) if i%4!=3 else 98304
                    high=i%5==4
                    name=f'set-{i%4}/sample-{i:03d}.'+('bin' if high else 'txt')
                    content=rng.randbytes(size) if high else (f'Generated document {seed} {i}.\n'.encode()*size)[:size]
                    result.create_file(name,content)
                    result.originals.append(name)
        return result

    @contextmanager
    def locked(self):
        if self._locked or not no_reparse(self.root,self.root) or identity(self.root)!=self.root_identity:
            raise ValueError('Fixture root replaced or already locked')
        with ExitStack() as stack:
            stack.enter_context(pin_directory(self.root,self.root_identity))
            for name, expected in self.directories.items():
                directory=self.root/name
                if not no_reparse(directory,self.root):
                    raise ValueError('Unsafe fixture directory')
                stack.enter_context(pin_directory(directory,expected))
            self._locked=True
            try:
                yield self
            finally:
                self._locked=False

    def _path(self,name):
        if not self._locked:
            raise ValueError('Fixture directories must be locked')
        p=PureWindowsPath(name)
        if (not isinstance(name,str) or p.drive or p.root or '..' in p.parts or ':' in name or '\x00' in name
                or len(p.parts)!=2 or p.parts[0] not in self.directories):
            raise ValueError('Path must stay in a fixed owned fixture directory')
        path=self.root/Path(*p.parts)
        if not path.parent.resolve().is_relative_to(self.root):
            raise ValueError('Path escapes fixture')
        return path

    @contextmanager
    def _handle(self,name):
        path=self._path(name)
        if name not in self.identities or not no_reparse(path,self.root):
            raise ValueError('Unregistered or unsafe fixture file')
        # Sampling can briefly hold a handle that denies deletion. Only retry acquisition.
        for attempt in range(51):
            guard=pin_file(path,self.identities[name])
            try:
                file=guard.__enter__()
                break
            except OSError as exc:
                if getattr(exc,'winerror',None) not in (32,33) or attempt==50:
                    raise
                time.sleep(.02)
        try:
            if final_handle_path(file)!=path:
                raise ValueError('Opened file moved outside its owned path')
            yield file
        finally:
            guard.__exit__(None,None,None)

    def create_file(self,name,data):
        path=self._path(name)
        if name in self.identities or len(data)>262144:
            raise ValueError('Existing file or oversized generated data')
        with path.open('xb',buffering=0) as stream:
            if final_handle_path(stream)!=path:
                raise ValueError('Created path changed')
            stream.write(data)
            info=os.fstat(stream.fileno())
            self.identities[name]=[info.st_dev,info.st_ino]

    def read(self,name):
        with self._handle(name) as stream:
            return stream.read(262145)

    def overwrite(self,name,data,*,offset=0):
        if len(data)>262144 or type(offset) is not int or not 0<=offset<=262144:
            raise ValueError('Generated mutation exceeds bounds')
        with self._handle(name) as stream:
            stream.seek(offset)
            stream.write(data)

    def rename(self,name,destination):
        target=self._path(destination)
        if destination in self.identities or target.exists():
            raise ValueError('Destination already exists')
        with self._handle(name) as stream:
            rename_pinned(stream,target)
        self.identities[destination]=self.identities.pop(name)

    def delete(self,name):
        import msvcrt
        with self._handle(name) as stream:
            # FILE_DISPOSITION_INFO contains a one-byte BOOLEAN; FileDispositionInfo=4.
            info=ctypes.c_ubyte(1)
            if not kernel_api().SetFileInformationByHandle(msvcrt.get_osfhandle(stream.fileno()),4,ctypes.byref(info),ctypes.sizeof(info)):
                raise ctypes.WinError(ctypes.get_last_error())
        self.identities.pop(name)


def run_workload(fixture,scenario,*,seed,pace=.04):
    if scenario not in SCENARIOS:
        raise ValueError('Unknown declared scenario')
    if not 0<=pace<=.1:
        raise ValueError('Workload pace exceeds bounds')
    rng=random.Random(seed)
    names=list(fixture.originals)
    rng.shuffle(names)
    operations=0
    for index,name in enumerate(names):
        if scenario=='document_edits':
            if index>=6:break
            fixture.overwrite(name,f'Controlled ordinary edit {index}.\n'.encode());operations+=1
        elif scenario=='bulk_copy':
            fixture.create_file(f'set-{index%4}/copy-{index}.bin',fixture.read(name));operations+=1
        elif scenario=='bulk_rename':
            suffix=PureWindowsPath(name).suffix
            fixture.rename(name,f'set-{index%4}/renamed-{index}{suffix}');operations+=1
        elif scenario=='archive_creation':
            if index>=6:break
            buffer=io.BytesIO()
            with zipfile.ZipFile(buffer,'w',compression=zipfile.ZIP_DEFLATED) as archive:
                archive.writestr('document.txt',fixture.read(name))
            fixture.create_file(f'set-{index%4}/archive-{index}.zip',buffer.getvalue());operations+=1
        elif scenario=='backup_overwrite':
            fixture.overwrite(name,fixture.read(names[(index+1)%len(names)]));operations+=1
        elif scenario=='cache_churn':
            target=f'set-{index%4}/cache-{index}.bin'
            fixture.create_file(target,rng.randbytes(4096));operations+=1
            time.sleep(pace)
            fixture.delete(target);operations+=1
        elif scenario=='random_overwrite':
            fixture.overwrite(name,rng.randbytes(len(fixture.read(name))));operations+=1
        elif scenario=='overwrite_rename':
            fixture.overwrite(name,rng.randbytes(len(fixture.read(name))));operations+=1
            time.sleep(pace)
            fixture.rename(name,f'set-{index%4}/changed-{index}.simulation');operations+=1
        elif scenario=='delete_recreate':
            data=rng.randbytes(len(fixture.read(name)))
            fixture.delete(name);operations+=1
            time.sleep(pace)
            fixture.create_file(name,data);operations+=1
        elif scenario=='partial_overwrite':
            if len(fixture.read(name))<=65536:continue
            fixture.overwrite(name,rng.randbytes(4096),offset=65536);operations+=1
        time.sleep(pace*(12 if scenario in {'document_edits','archive_creation'} else 1))
    return dict(scenario=scenario,operations=operations,real_malware=False,source_kind=SCENARIOS[scenario])
