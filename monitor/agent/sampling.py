from collections import Counter
from dataclasses import dataclass
from pathlib import Path
import ctypes
import hashlib
import math
import os
import stat

@dataclass(frozen=True)
class Fingerprint:
    identity: str
    size: int
    mtime_ns: int
    ctime_ns: int
    digest: str


def file_version(info):
    # Birth time distinguishes recycled file IDs on filesystems that expose it.
    identity = f'{info.st_dev}:{info.st_ino}:{getattr(info, "st_birthtime_ns", 0)}'
    return identity, info.st_size, info.st_mtime_ns, info.st_ctime_ns


@dataclass
class SampleResult:
    entropy: float | None = None
    size: int | None = None
    bytes_read: int = 0
    status: str = 'unavailable'
    fingerprint: Fingerprint | None = None

def safe_relative(root: Path, path: Path):
    """Lexical containment, including missing/deleted files; no filesystem reads."""
    try:
        absolute = Path(os.path.abspath(path))
        relative = absolute.relative_to(root)
        return relative.as_posix() if relative.parts else None
    except ValueError:
        return None

def no_reparse(path: Path, root: Path):
    for p in [path, *path.parents]:
        st = p.lstat()
        if stat.S_ISLNK(st.st_mode) or getattr(st,'st_file_attributes',0) & 0x400:
            return False
        if p == root:
            return True
    return False

def final_handle_path(file):
    if os.name == 'nt':
        import msvcrt
        from ctypes import wintypes
        kernel = ctypes.WinDLL('kernel32',use_last_error=True)
        function = kernel.GetFinalPathNameByHandleW
        function.argtypes = [wintypes.HANDLE,wintypes.LPWSTR,wintypes.DWORD,wintypes.DWORD]
        function.restype = wintypes.DWORD
        buf = ctypes.create_unicode_buffer(32768)
        result = function(msvcrt.get_osfhandle(file.fileno()),buf,len(buf),0)
        if not result or result >= len(buf):
            raise OSError('Cannot verify opened file path')
        value = buf.value
        if value.startswith('\\\\?\\UNC\\'):
            value = '\\\\' + value[8:]
        elif value.startswith('\\\\?\\'):
            value = value[4:]
        return Path(value)
    return Path(os.readlink(f'/proc/self/fd/{file.fileno()}'))

def sample_file(root: Path, relative_path: str):
    root = Path(root).absolute()
    path = root / relative_path
    if not safe_relative(root,path) or '..' in Path(relative_path).parts:
        return SampleResult(status='unsafe_path')
    try:
        if not no_reparse(path,root):
            return SampleResult(status='unsafe_path')
        with path.open('rb',buffering=0) as file:
            final = final_handle_path(file)
            info = os.fstat(file.fileno())
            if not safe_relative(root,final) or not no_reparse(final,root) or not stat.S_ISREG(info.st_mode):
                return SampleResult(status='unsafe_path')
            data = file.read(65536)
            after = os.fstat(file.fileno())
            if file_version(info) != file_version(after) or len(data) != min(65536, info.st_size):
                return SampleResult(status='unavailable')
        # Also reject a path replaced/renamed while its previous handle was open.
        if not no_reparse(path, root):
            return SampleResult(status='unsafe_path')
        # On Windows Python's path stat may report creation time as ctime while
        # fstat reports change time. Compare identity/size/mtime across those APIs;
        # the full version (including change time) was checked on the handle above.
        if file_version(after)[:3] != file_version(path.lstat())[:3] or not after.st_ino:
            return SampleResult(status='unavailable')
        entropy = -sum((n/len(data))*math.log2(n/len(data)) for n in Counter(data).values()) if data else 0.0
        fingerprint = Fingerprint(*file_version(after), hashlib.sha256(data).hexdigest())
        return SampleResult(entropy,info.st_size,len(data),'ok',fingerprint)
    except (OSError,ValueError):
        return SampleResult(status='unavailable')
