"""Lazy startup enumeration; one directory entry per worker scan step."""
import os
from pathlib import Path
import stat

from monitor.agent.sampling import no_reparse, safe_relative


def scan_files(root, on_error):
    stack = []
    try:
        try:
            stack.append(os.scandir(root))
        except OSError:
            on_error()
            return
        while stack:
            try:
                entry = next(stack[-1])
            except StopIteration:
                stack.pop().close()
                continue
            except OSError:
                on_error()
                stack.pop().close()
                yield None
                continue
            try:
                info = entry.stat(follow_symlinks=False)
                reparse = stat.S_ISLNK(info.st_mode) or getattr(info,'st_file_attributes',0) & 0x400
                if stat.S_ISDIR(info.st_mode) and not reparse:
                    if no_reparse(Path(entry.path), root):
                        stack.append(os.scandir(entry.path))
                    else:
                        on_error()
                    yield None
                elif stat.S_ISREG(info.st_mode) or reparse:
                    # The sampler records unsafe links without following them.
                    yield safe_relative(root, Path(entry.path))
                else:
                    on_error()
                    yield None
            except FileNotFoundError:
                yield None  # It disappeared before it could be baselined.
            except OSError:
                on_error()
                yield None
    finally:
        for iterator in stack:
            iterator.close()
