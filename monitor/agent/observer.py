"""Windows watcher that excludes access-only changes caused by read sampling."""
import os
from watchdog.observers import Observer


if os.name == 'nt':
    import ctypes
    from watchdog.observers.api import BaseObserver
    from watchdog.observers.read_directory_changes import WindowsApiEmitter
    from watchdog.observers import winapi

    class ContentEmitter(WindowsApiEmitter):
        def _read_events(self):
            if not self._whandle:
                return []
            buffer = ctypes.create_string_buffer(winapi.BUFFER_SIZE)
            nbytes = winapi.DWORD()
            try:
                # Keep writes, size, names, attributes and security notifications.
                # This per-emitter mask does not alter watchdog's process globals.
                winapi.ReadDirectoryChangesW(
                    self._whandle, ctypes.byref(buffer), len(buffer), self.watch.is_recursive,
                    winapi.WATCHDOG_FILE_NOTIFY_FLAGS & ~winapi.FILE_NOTIFY_CHANGE_LAST_ACCESS,
                    ctypes.byref(nbytes), None, None)
            except OSError as error:
                if error.winerror == winapi.ERROR_OPERATION_ABORTED:
                    return []
                if winapi._is_observed_path_deleted(self._whandle, self.watch.path):
                    return [winapi.WinAPINativeEvent(winapi.FILE_ACTION_REMOVED_SELF, '.')]
                raise
            # Buffer decoding and lifecycle are watchdog 6.0.0's implementation
            # (the project's pinned version); only the native filter differs.
            return [winapi.WinAPINativeEvent(action, path)
                    for action, path in winapi._parse_event_buffer(buffer.raw, nbytes.value)]


def create_observer():
    return BaseObserver(ContentEmitter) if os.name == 'nt' else Observer()
