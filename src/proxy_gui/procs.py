"""Running programs with their command lines, read directly from Windows. No program (and no PowerShell) is started."""
from __future__ import annotations

import ctypes
import sys

from . import linux

_SNAPSHOT_PROCESSES = 0x2
_QUERY_LIMITED = 0x1000
_COMMAND_LINE = 60          # NtQueryInformationProcess: ProcessCommandLineInformation


def command_lines(names: set[str]) -> list[dict]:
    """[{"pid", "name", "cmd"}] for programs whose file name is in `names` (lower case). cmd is "" when Windows will
    not show it."""
    if sys.platform != "win32":
        return linux.command_lines(names)
    from ctypes import wintypes

    class Entry(ctypes.Structure):
        _fields_ = [("dwSize", wintypes.DWORD), ("cntUsage", wintypes.DWORD), ("pid", wintypes.DWORD),
                    ("heap", ctypes.c_size_t), ("module", wintypes.DWORD), ("threads", wintypes.DWORD),
                    ("parent", wintypes.DWORD), ("priority", ctypes.c_long), ("flags", wintypes.DWORD),
                    ("name", wintypes.WCHAR * 260)]

    class Text(ctypes.Structure):
        _fields_ = [("length", wintypes.USHORT), ("maximum", wintypes.USHORT), ("buffer", ctypes.c_void_p)]

    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    ntdll = ctypes.WinDLL("ntdll")
    kernel.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
    kernel.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
    kernel.Process32FirstW.argtypes = kernel.Process32NextW.argtypes = [wintypes.HANDLE, ctypes.c_void_p]
    kernel.OpenProcess.restype = wintypes.HANDLE
    kernel.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel.CloseHandle.argtypes = [wintypes.HANDLE]
    ntdll.NtQueryInformationProcess.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.ULONG,
                                                ctypes.POINTER(wintypes.ULONG)]

    def command_line(pid: int) -> str:
        handle = kernel.OpenProcess(_QUERY_LIMITED, False, pid)
        if not handle:
            return ""
        try:
            size = wintypes.ULONG(0)
            ntdll.NtQueryInformationProcess(handle, _COMMAND_LINE, None, 0, ctypes.byref(size))
            if not size.value:
                return ""
            data = ctypes.create_string_buffer(size.value)
            if ntdll.NtQueryInformationProcess(handle, _COMMAND_LINE, data, size, ctypes.byref(size)) != 0:
                return ""
            text = Text.from_buffer(data)
            return ctypes.wstring_at(text.buffer, text.length // 2) if text.buffer else ""
        finally:
            kernel.CloseHandle(handle)

    snapshot = kernel.CreateToolhelp32Snapshot(_SNAPSHOT_PROCESSES, 0)
    if snapshot == wintypes.HANDLE(-1).value:
        raise OSError(ctypes.get_last_error(), "cannot list programs")
    rows = []
    try:
        entry = Entry()
        entry.dwSize = ctypes.sizeof(entry)
        more = kernel.Process32FirstW(snapshot, ctypes.byref(entry))
        while more:
            if entry.name.lower() in names:
                rows.append({"pid": entry.pid, "name": entry.name, "cmd": command_line(entry.pid)})
            more = kernel.Process32NextW(snapshot, ctypes.byref(entry))
    finally:
        kernel.CloseHandle(snapshot)
    return rows
