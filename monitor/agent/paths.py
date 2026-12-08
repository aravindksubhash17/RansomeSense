"""Filesystem path keys, without Unicode case-fold expansions such as sharp-s."""
import os


def path_key(path):
    return os.path.normcase(str(path)).replace('\\', '/')


def at_or_below(candidate, parent):
    candidate, parent = path_key(candidate), path_key(parent).rstrip('/')
    return candidate == parent or candidate.startswith(parent + '/')
