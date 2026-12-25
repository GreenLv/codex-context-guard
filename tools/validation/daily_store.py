"""Bind Store registration separately from the optional running-app target."""
from __future__ import annotations

import ctypes
import ntpath
import os
import re
from dataclasses import dataclass
from pathlib import Path

from tools.validation import daily_upgrade as daily
from tools.validation import host_process_inventory as inventory

require = daily.require
REGISTRATION_ERROR = ("Desktop package moved or registration is ambiguous. Review the current path "
                      "and use a new plan and batch before switching")
TARGET_ERROR = ("Cannot confirm the running Desktop launch identity. Keep Desktop open and "
                "retry with --no-reopen to open it manually after verification")


@dataclass(frozen=True)
class Registration:
    package: str
    entries: tuple[tuple[str, str], ...]


@dataclass(frozen=True)
class Target:
    registration: Registration
    identifier: str


def parse(raw: bytes) -> Registration:
    """Only exact matches from the package query, independent of output order."""
    require(0 < len(raw) <= 65536 and raw.isascii(), REGISTRATION_ERROR)
    entries = {}
    packages = set()
    for line in raw.decode("ascii").splitlines():
        match = re.fullmatch(r"([\w.-]+)\|([\w.-]+)!([\w.-]+)\|(default|none)", line)
        require(match, REGISTRATION_ERROR)
        package, family, app, visibility = match.groups()
        packages.add((package, family))
        require(len(packages) == 1 and app.casefold() not in entries, REGISTRATION_ERROR)
        entries[app.casefold()] = (family + "!" + app, visibility)
    require(entries, REGISTRATION_ERROR)
    return Registration(packages.pop()[0], tuple(sorted(entries.values())))


def registered(path: Path) -> Registration:
    # Only Windows PowerShell has the native Appx module. Neither a plan nor
    # a display name supplies a shell target.
    shell = Path(os.environ["SystemRoot"]) / "System32/WindowsPowerShell/v1.0/powershell.exe"
    script = r"""
$ErrorActionPreference = 'Stop'
$file = $env:CG_DESKTOP_FILE
$cmp = [StringComparison]::OrdinalIgnoreCase
foreach ($p in Get-AppxPackage) {
    $root = $p.InstallLocation
    if (-not $root -or -not $file.StartsWith($root + '\', $cmp)) { continue }
    $manifest = Get-AppxPackageManifest -Package $p.PackageFullName
    foreach ($app in $manifest.Package.Applications.Application) {
        if (-not $app.Executable -or -not $file.Equals((Join-Path $root $app.Executable), $cmp)) { continue }
        $visual = @($app.SelectNodes("./*[local-name()='VisualElements']"))
        if ($visual.Count -ne 1) { throw 'Invalid app visual registration' }
        $entry = 'default'
        if ($visual[0].HasAttribute('AppListEntry')) { $entry = $visual[0].GetAttribute('AppListEntry') }
        Write-Output ($p.PackageFullName + '|' + $p.PackageFamilyName + '!' + $app.Id + '|' + $entry)
    }
}
"""
    result = daily._probe_run([str(shell), "-NoProfile", "-NonInteractive", "-Command", script],
                              {**daily._scrubbed_env(), "CG_DESKTOP_FILE": str(path)})
    require(result.returncode == 0, REGISTRATION_ERROR)
    return parse(result.stdout)


def _process_string(query, handle) -> str:
    query.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint32), ctypes.c_wchar_p]
    query.restype = ctypes.c_long
    size = ctypes.c_uint32()
    # ERROR_INSUFFICIENT_BUFFER, required size includes the terminator.
    require(query(handle, ctypes.byref(size), None) == 122 and 1 < size.value <= 1024, TARGET_ERROR)
    buffer = ctypes.create_unicode_buffer(size.value)
    require(query(handle, ctypes.byref(size), buffer) == 0
            and size.value == len(buffer.value) + 1, TARGET_ERROR)
    return buffer.value


def _identity(api, pid, path, root):
    """Check the image, creation time and (for roots) AppModel IDs on one handle."""
    handle = api.OpenProcess(inventory._WIN_QUERY_LIMITED, 0, pid)
    require(handle and handle != ctypes.c_void_p(-1).value, TARGET_ERROR)
    try:
        image = ctypes.create_unicode_buffer(inventory._WIN_IMAGE_BUFFER)
        size = ctypes.c_ulong(len(image))
        require(api.QueryFullProcessImageNameW(handle, 0, image, ctypes.byref(size))
                and size.value < len(image) and ntpath.normcase(image.value) == ntpath.normcase(path),
                TARGET_ERROR)
        times = [ctypes.c_uint64() for _ in range(4)]
        api.GetProcessTimes.argtypes = [ctypes.c_void_p] + [ctypes.POINTER(ctypes.c_uint64)] * 4
        api.GetProcessTimes.restype = ctypes.c_int
        require(api.GetProcessTimes(handle, *(ctypes.byref(t) for t in times)) and times[0].value,
                TARGET_ERROR)
        identity = None
        if root:
            identity = (_process_string(api.GetPackageFullName, handle),
                        _process_string(api.GetApplicationUserModelId, handle))
        return times[0].value, identity
    finally:
        require(api.CloseHandle(handle), TARGET_ERROR)


def _snapshot(path: Path) -> dict:
    # A 'running' summary may hide unreadable same-name candidates. Examine
    # the raw bounded inventory before deciding which rows are roots.
    api = inventory._windows_kernel32()
    names = inventory.windows_candidate_basenames([str(path)])
    observed = inventory._enumerate_windows(names, api)
    parents = {}
    for row in observed["rows"]:
        name = row["exe_name"]
        if not name:
            require(row["pid"] in (0, 4), TARGET_ERROR)
        elif ntpath.normcase(name) in names:
            require(row["executable"], TARGET_ERROR)
            if ntpath.normcase(row["executable"]) == ntpath.normcase(path):
                parents[row["pid"]] = row["ppid"]
    rows = {pid: (ppid, *_identity(api, pid, path, ppid not in parents))
            for pid, ppid in parents.items()}
    for ppid, created, _ in rows.values():
        # Reject cycles and a reused parent PID.
        require(ppid not in rows or rows[ppid][1] < created, TARGET_ERROR)
    return rows


def target(path: Path, registration: Registration, previous: Target | None = None) -> Target:
    if previous is not None:
        # The process is expected to be gone after the normal quit.
        require(previous.registration == registration, "Desktop registration changed before reopen")
        identifier = previous.identifier
    elif len(registration.entries) == 1:
        identifier = registration.entries[0][0]
    else:
        try:
            first = _snapshot(path)
            require(first == _snapshot(path), TARGET_ERROR)
        except (OSError, AttributeError, inventory.InventoryError):
            raise daily.UpgradeError(TARGET_ERROR) from None
        roots = {identity for _, _, identity in first.values() if identity is not None}
        require(len(roots) == 1, TARGET_ERROR)
        package, identifier = roots.pop()
        require(package == registration.package, TARGET_ERROR)
    require((identifier, "default") in registration.entries, TARGET_ERROR)
    return Target(registration, identifier)
