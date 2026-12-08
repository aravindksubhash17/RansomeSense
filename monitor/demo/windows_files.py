"""Windows-only handles that pin disposable fixture identities during mutation."""
from contextlib import contextmanager
import ctypes
from ctypes import wintypes
import os
from pathlib import Path

def identity(path):
    info=Path(path).stat()
    return [info.st_dev,info.st_ino]

def kernel_api():
    if os.name!='nt':
        raise ValueError('The guarded file workload requires Windows')
    api=ctypes.WinDLL('kernel32',use_last_error=True)
    api.CreateFileW.argtypes=[wintypes.LPCWSTR,wintypes.DWORD,wintypes.DWORD,ctypes.c_void_p,wintypes.DWORD,wintypes.DWORD,wintypes.HANDLE]
    api.CreateFileW.restype=wintypes.HANDLE
    api.CloseHandle.argtypes=[wintypes.HANDLE]
    api.CloseHandle.restype=wintypes.BOOL
    api.SetFileInformationByHandle.argtypes=[wintypes.HANDLE,ctypes.c_int,ctypes.c_void_p,wintypes.DWORD]
    api.SetFileInformationByHandle.restype=wintypes.BOOL
    return api

@contextmanager
def pin_directory(path,expected):
    api=kernel_api()
    # FILE_LIST_DIRECTORY participates in share checks; a zero-access metadata
    # handle does not block renames on Windows, even without FILE_SHARE_DELETE.
    handle=api.CreateFileW(str(path),1,3,None,3,0x02000000|0x00200000,None)
    if handle==wintypes.HANDLE(-1).value:raise ctypes.WinError(ctypes.get_last_error())
    try:
        if identity(path)!=expected:raise ValueError('Demo directory identity changed')
        yield
    finally:
        api.CloseHandle(handle)

@contextmanager
def pin_file(path,expected):
    import msvcrt
    api=kernel_api()
    # Read/write/delete for our handle, sharing reads only. Other writers/renamers are excluded.
    handle=api.CreateFileW(str(path),0x80000000|0x40000000|0x10000,1,None,3,0x00200000,None)
    if handle==wintypes.HANDLE(-1).value:raise ctypes.WinError(ctypes.get_last_error())
    try:
        fd=msvcrt.open_osfhandle(handle,os.O_RDWR|os.O_BINARY)
    except Exception:
        api.CloseHandle(handle);raise
    with os.fdopen(fd,'r+b',buffering=0) as file:
        info=os.fstat(file.fileno())
        if [info.st_dev,info.st_ino]!=expected or info.st_nlink!=1:
            raise ValueError('Disposable fixture identity changed')
        yield file

def rename_pinned(file,destination):
    import msvcrt
    encoded=str(destination).encode('utf-16-le')
    class RenameInfo(ctypes.Structure):
        _fields_=[('ReplaceIfExists',wintypes.BOOL),('RootDirectory',wintypes.HANDLE),
                  ('FileNameLength',wintypes.DWORD),('FileName',wintypes.WCHAR*(len(encoded)//2+1))]
    info=RenameInfo()
    info.ReplaceIfExists=False;info.RootDirectory=None;info.FileNameLength=len(encoded)
    info.FileName=str(destination)
    api=kernel_api()
    if not api.SetFileInformationByHandle(msvcrt.get_osfhandle(file.fileno()),3,ctypes.byref(info),ctypes.sizeof(info)):
        raise ctypes.WinError(ctypes.get_last_error())
