"""Short-lived host checks for the optional daily one-exit workflow."""
from __future__ import annotations

import ctypes
import os
import plistlib
import re
import subprocess
import sys
from contextlib import contextmanager
from pathlib import Path

from tools.validation import daily_upgrade as daily

require = daily.require
RECHECK_DELAYS = (0.15, 0.35, 0.6, 1.0, 1.5, 2.0, 2.5, 3.0)


@contextmanager
def exclusive(home: Path):
    """Kernel lifetime only. No service, pid file or lock file in the user's HOME."""
    if os.name == "nt":
        from ctypes import wintypes

        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        create = kernel.CreateMutexW
        create.argtypes = [wintypes.LPVOID, wintypes.BOOL, wintypes.LPCWSTR]
        create.restype = wintypes.HANDLE
        close = kernel.CloseHandle
        close.argtypes = [wintypes.HANDLE]
        close.restype = wintypes.BOOL
        name = "Global\\ContextGuardUpgrade-" + daily.base.digest(os.path.normcase(str(home)))
        ctypes.set_last_error(0)
        handle = create(None, False, name)
        error = ctypes.get_last_error()
        require(handle, "could not establish the upgrade lock")
        try:
            require(error != 183, "another upgrade is active for this HOME")
            yield
        finally:
            close(handle)
    else:
        import fcntl

        fd = os.open(home, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise daily.UpgradeError("another upgrade is active for this HOME") from None
            yield
        finally:
            os.close(fd)


def recheck(observe, transient, initial=None):
    """Retry only a short-lived observation gap. Never manufacture absence."""
    deadline = daily._now() + 12
    state = observe() if initial is None else initial
    for delay in RECHECK_DELAYS:
        if not transient(state) or daily._now() + delay >= deadline:
            break
        daily._sleep(delay)
        if daily._now() >= deadline:
            break
        state = observe()
    return state


def _settled_inventory(observe, initial=None):
    def transient(state):
        return (state["status"] == "unknown" and state.get("enumeration", {}).get("status") == "observed"
                and state.get("counts", {}).get("unreadable"))

    return recheck(observe, transient, initial)


def desktop_state(executable, markers, tools, initial=None):
    return _settled_inventory(lambda: daily._host_inventory(executable, markers, tools), initial)


def clients(plan, tools):
    """Identify only the exact pinned Desktop and CLI. Ignore sandbox services."""
    paths = [plan["desktop_executable"], plan["cli"]]
    markers = plan["sandbox_markers"]
    candidates = daily.inventory.windows_candidate_basenames(paths, markers)

    def observe():
        observed = daily.inventory.enumerate_processes(
            ps=tools.get("ps", {}).get("path"), candidate_basenames=candidates)
        return daily.inventory.classify(observed, paths, markers)

    return _settled_inventory(observe)["status"]


def _app_id(path: Path) -> str:
    # Store installations can require shell activation. Match the exact
    # registered package *and* executable, never a name search or a URI
    # supplied in a plan. Windows PowerShell has the native Appx module.
    shell = Path(os.environ["SystemRoot"]) / "System32/WindowsPowerShell/v1.0/powershell.exe"
    script = r"""
$ErrorActionPreference = 'Stop'
$file = $env:CG_DESKTOP_FILE
foreach ($p in Get-AppxPackage) {
    $root = $p.InstallLocation
    if (-not $root -or -not $file.StartsWith($root + '\', [StringComparison]::OrdinalIgnoreCase)) {
        continue
    }
    $manifest = Get-AppxPackageManifest -Package $p.PackageFullName
    foreach ($app in $manifest.Package.Applications.Application) {
        if ($app.Executable -and (Join-Path $root $app.Executable) -eq $file) {
            Write-Output ($p.PackageFamilyName + '!' + $app.Id)
        }
    }
}
"""
    result = daily._probe_run([str(shell), "-NoProfile", "-NonInteractive", "-Command", script],
                              {**daily._scrubbed_env(), "CG_DESKTOP_FILE": str(path)})
    identifier = result.stdout.decode("ascii").strip()
    require(result.returncode == 0 and re.fullmatch(r"[\w.-]+![\w.-]+", identifier),
            "Desktop package moved or registration is ambiguous. Review the current path "
            "and use a new plan and batch before switching")
    return identifier


def registered_app(path: Path) -> str | None:
    """An obsolete Store executable can still exist after an update."""
    if sys.platform == "win32" and "windowsapps" in {part.casefold() for part in path.parts}:
        return _app_id(path)
    return None


def activation(subject: dict) -> tuple[str, str]:
    """Choose only the original verified executable or its verified container."""
    desktop = subject["desktop_executable"]
    path = Path(desktop["path"])
    publisher = desktop["publisher"]
    require(publisher.get("verified") is True and publisher.get("identity"),
            "automatic reopen needs a verified Desktop publisher, or use --no-reopen")
    if os.name == "nt":
        require(path.suffix.lower() == ".exe", "expected the signed Desktop executable")
        identifier = registered_app(path)
        if identifier is not None:
            return "appx", identifier
        return "exe", str(path)
    require(sys.platform == "darwin" and path.parent.name == "MacOS"
            and path.parent.parent.name == "Contents" and path.parents[2].suffix == ".app",
            "automatic reopen needs a signed app bundle, or use --no-reopen")
    bundle = path.parents[2]
    info = daily.base._absolute_real(str(bundle / "Contents/Info.plist"), "app info", file=True)
    with info.open("rb") as stream:
        require(plistlib.load(stream).get("CFBundleExecutable") == path.name,
                "Desktop bundle would open a different executable")
    signed = daily._host_publisher(bundle, daily._scrubbed_env(), subject["host_tools"],
                                   expected_team=publisher["identity"])
    require(signed.get("verified") is True and signed["identity"] == publisher["identity"],
            "cannot verify Desktop bundle signature")
    return "app", str(bundle)


def reopen(subject: dict, expected: tuple[str, str]) -> str:
    desktop = subject["desktop_executable"]
    path = daily.base._absolute_real(desktop["path"], "Desktop", file=True)
    tools = subject["host_tools"]
    require(daily._sha_loose(path) == desktop["sha256"]
            and daily._host_publisher(path, daily._scrubbed_env(), tools) == desktop["publisher"]
            and activation(subject) == expected, "Desktop changed before reopen")
    state = desktop_state(str(path), [p["path"] for p in subject["sandbox_markers"]], tools)
    if state["status"] == "running":
        return "already_running"
    require(state["status"] == "absent", "Desktop visibility unknown before reopen")
    kind, name = expected
    if kind == "app":
        subprocess.run(["/usr/bin/open", name], check=True, timeout=20, capture_output=True,
                       env=daily._scrubbed_env())
    elif kind == "appx":
        os.startfile("shell:AppsFolder\\" + name)
    else:
        os.startfile(name)
    return "requested"
