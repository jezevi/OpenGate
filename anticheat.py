"""Read-only anti-cheat detection and clean WinDivert kernel driver unload helpers.

Safety properties:
  * Uses only CreateToolhelp32Snapshot (no OpenProcess, no memory reads, no hooks/DLLs).
  * Unloads the WinDivert kernel service from Windows SCM cleanly on Stop/Exit so no
    packet-filter driver remains active when launching strict Ring-0 anti-cheat games.
"""

from __future__ import annotations

import ctypes
import ctypes.wintypes as wintypes
import sys
import time
from typing import Iterable

_TH32CS_SNAPPROCESS = 0x00000002
_SC_MANAGER_CONNECT = 0x0001
_SERVICE_STOP = 0x0020
_SERVICE_QUERY_STATUS = 0x0004
_DELETE = 0x00010000
_SERVICE_CONTROL_STOP = 0x00000001
_SERVICE_STOPPED = 0x00000001

# Strict Ring-0 anti-cheats that actively conflict with loaded WinDivert kernel drivers.
STRICT_ANTICHEAT_PROCESSES: dict[str, str] = {
    "vgc.exe": "Riot Vanguard",
    "valorant.exe": "Riot Vanguard",
    "valorant-win64-shipping.exe": "Riot Vanguard",
    "faceitclient.exe": "FACEIT AC",
    "faceitservice.exe": "FACEIT AC",
    "faceit.exe": "FACEIT AC",
}

# Informational anti-cheat processes (detected for UI telemetry; normally safe with WinDivert
# port-filtered bypass, unless user chooses to pause).
ADVISORY_ANTICHEAT_PROCESSES: dict[str, str] = {
    "easyanticheat.exe": "Easy Anti-Cheat",
    "easyanticheat_eos.exe": "Easy Anti-Cheat",
    "beservice.exe": "BattlEye",
}


class _PROCESSENTRY32W(ctypes.Structure):
    _fields_ = [
        ("dwSize", wintypes.DWORD),
        ("cntUsage", wintypes.DWORD),
        ("th32ProcessID", wintypes.DWORD),
        ("th32DefaultHeapID", ctypes.c_void_p),
        ("th32ModuleID", wintypes.DWORD),
        ("cntThreads", wintypes.DWORD),
        ("th32ParentProcessID", wintypes.DWORD),
        ("pcPriClassBase", wintypes.LONG),
        ("dwFlags", wintypes.DWORD),
        ("szExeFile", wintypes.WCHAR * 260),
    ]


class _SERVICE_STATUS(ctypes.Structure):
    _fields_ = [
        ("dwServiceType", wintypes.DWORD),
        ("dwCurrentState", wintypes.DWORD),
        ("dwControlsAccepted", wintypes.DWORD),
        ("dwWin32ExitCode", wintypes.DWORD),
        ("dwServiceSpecificExitCode", wintypes.DWORD),
        ("dwCheckPoint", wintypes.DWORD),
        ("dwWaitHint", wintypes.DWORD),
    ]


def snapshot_process_names() -> set[str]:
    """Return lowercase executable names via read-only Toolhelp32 snapshot (no OpenProcess)."""
    if sys.platform != "win32":
        return set()
    k32 = ctypes.windll.kernel32
    k32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
    k32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
    k32.Process32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(_PROCESSENTRY32W)]
    k32.Process32FirstW.restype = wintypes.BOOL
    k32.Process32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(_PROCESSENTRY32W)]
    k32.Process32NextW.restype = wintypes.BOOL
    k32.CloseHandle.argtypes = [wintypes.HANDLE]
    k32.CloseHandle.restype = wintypes.BOOL

    snap = k32.CreateToolhelp32Snapshot(_TH32CS_SNAPPROCESS, 0)
    invalid = wintypes.HANDLE(-1).value
    if not snap or snap == invalid:
        return set()

    names: set[str] = set()
    entry = _PROCESSENTRY32W()
    entry.dwSize = ctypes.sizeof(_PROCESSENTRY32W)
    try:
        ok = bool(k32.Process32FirstW(snap, ctypes.byref(entry)))
        while ok:
            exe = str(entry.szExeFile).strip().lower()
            if exe:
                names.add(exe)
            ok = bool(k32.Process32NextW(snap, ctypes.byref(entry)))
    finally:
        k32.CloseHandle(snap)
    return names


def detect_active_anticheats(
    process_names: Iterable[str] | None = None,
) -> tuple[list[str], list[str]]:
    """Return ``(strict_conflicts, advisory_detected)`` from current process snapshot."""
    names = (
        {n.strip().lower() for n in process_names}
        if process_names is not None
        else snapshot_process_names()
    )

    strict: list[str] = []
    advisory: list[str] = []
    for exe in sorted(names):
        if exe in STRICT_ANTICHEAT_PROCESSES:
            label = STRICT_ANTICHEAT_PROCESSES[exe]
            if label not in strict:
                strict.append(label)
        elif exe in ADVISORY_ANTICHEAT_PROCESSES:
            label = ADVISORY_ANTICHEAT_PROCESSES[exe]
            if label not in advisory:
                advisory.append(label)
    return strict, advisory


def unload_windivert_driver(
    service_names: tuple[str, ...] = ("WinDivert", "WinDivert1.4", "WinDivert14"),
) -> list[str]:
    """Stop and unregister stopped WinDivert kernel services so no driver lingers in memory."""
    if sys.platform != "win32":
        return []

    advapi32 = ctypes.windll.advapi32
    advapi32.OpenSCManagerW.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD]
    advapi32.OpenSCManagerW.restype = ctypes.c_void_p
    advapi32.OpenServiceW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR, wintypes.DWORD]
    advapi32.OpenServiceW.restype = ctypes.c_void_p
    advapi32.QueryServiceStatus.argtypes = [ctypes.c_void_p, ctypes.POINTER(_SERVICE_STATUS)]
    advapi32.QueryServiceStatus.restype = wintypes.BOOL
    advapi32.ControlService.argtypes = [
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(_SERVICE_STATUS),
    ]
    advapi32.ControlService.restype = wintypes.BOOL
    advapi32.DeleteService.argtypes = [ctypes.c_void_p]
    advapi32.DeleteService.restype = wintypes.BOOL
    advapi32.CloseServiceHandle.argtypes = [ctypes.c_void_p]
    advapi32.CloseServiceHandle.restype = wintypes.BOOL

    scm = advapi32.OpenSCManagerW(None, None, _SC_MANAGER_CONNECT)
    if not scm:
        return []

    unloaded: list[str] = []
    try:
        for svc_name in service_names:
            svc = advapi32.OpenServiceW(
                ctypes.c_void_p(scm),
                svc_name,
                _SERVICE_STOP | _SERVICE_QUERY_STATUS | _DELETE,
            )
            if not svc:
                continue
            try:
                status = _SERVICE_STATUS()
                if advapi32.QueryServiceStatus(ctypes.c_void_p(svc), ctypes.byref(status)):
                    if status.dwCurrentState != _SERVICE_STOPPED:
                        advapi32.ControlService(
                            ctypes.c_void_p(svc),
                            _SERVICE_CONTROL_STOP,
                            ctypes.byref(status),
                        )
                        deadline = time.monotonic() + 1.5
                        while (
                            status.dwCurrentState != _SERVICE_STOPPED
                            and time.monotonic() < deadline
                        ):
                            time.sleep(0.05)
                            if not advapi32.QueryServiceStatus(
                                ctypes.c_void_p(svc), ctypes.byref(status)
                            ):
                                break
                advapi32.DeleteService(ctypes.c_void_p(svc))
                unloaded.append(svc_name)
            finally:
                advapi32.CloseServiceHandle(ctypes.c_void_p(svc))
    finally:
        advapi32.CloseServiceHandle(ctypes.c_void_p(scm))

    return unloaded
