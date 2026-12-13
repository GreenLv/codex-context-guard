# PowerShell thin launcher for the daily-upgrade entry.
#
# Supported runtime: Windows PowerShell 5.1 and PowerShell 7 (pwsh). The
# syntax below deliberately avoids PowerShell-7-only operators (ternary, null
# coalescing) so one script serves both shells. The POSIX twin is
# run_daily_upgrade.sh; both exec the same testable Python core with
# passthrough arguments exactly once after probing the interpreter.
#
# Usage: run_daily_upgrade.ps1 -Target daily [-Python C:\...\python.exe] [-Arguments @("--plan", ...)]
#
# Every runtime starts with -B so the source checkout stays free of bytecode.
# A missing or refused interpreter exits 2 with an actionable message and
# never falls back to a random command.
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet("daily", "print-argv")]
    [string]$Target,
    [string]$Python,
    [Parameter(ValueFromRemainingArguments = $true)]
    [string[]]$Arguments = @()
)

$ErrorActionPreference = "Stop"
$PSNativeCommandUseErrorActionPreference = $false
$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path

# Real-entry probe mode: echoes the parsed argument vector as JSON and
# exits 0 without touching any target.
if ($Target -eq "print-argv") {
    ConvertTo-Json -InputObject @("print-argv", $Arguments) -Compress
    exit 0
}

$targetPath = Join-Path $scriptDir "daily_upgrade.py"
if (-not (Test-Path -LiteralPath $targetPath -PathType Leaf)) {
    [Console]::Error.WriteLine("Daily upgrade target module is missing.")
    exit 2
}

function Test-PythonRuntime {
    param([string]$Path, [string[]]$InterpreterArgs)
    # Windows PowerShell 5.1 can turn redirected native stderr into a
    # terminating error. Limit the exception to candidate discovery. Guard
    # against a stale exit code if a process never starts.
    try {
        $ErrorActionPreference = "Continue"
        $global:LASTEXITCODE = 2
        $probe = & $Path @InterpreterArgs -B -I -S -c @'
import sys
if sys.version_info < (3, 10):
    raise SystemExit(2)
print('CG-PYTHON-3.10-RUNTIME-VERIFIED')
'@ 2>$null
        return ($global:LASTEXITCODE -eq 0 -and
                "$probe".Trim() -ceq "CG-PYTHON-3.10-RUNTIME-VERIFIED")
    } catch {
        return $false
    }
}

$pinned = $PSBoundParameters.ContainsKey("Python")
if ($pinned -and ($Python -notmatch '^(?:[A-Za-z]:\\|\\\\).+\.exe$' -or
        -not (Test-Path -LiteralPath $Python -PathType Leaf))) {
    [Console]::Error.WriteLine("An absolute path to a Python executable is required.")
    exit 2
}
foreach ($name in @("python3.14", "python3.13", "python3.12", "python3.11",
                     "python3.10", "python3", "python", "py")) {
    $resolvedArgs = @()
    if ($pinned) {
        $paths = @($Python)
    } else {
        $paths = @(Get-Command -Name "$name.exe" -All -CommandType Application -ErrorAction SilentlyContinue |
            ForEach-Object { $_.Source })
        if ($name -eq "py") { $resolvedArgs = @("-3") }
    }
    foreach ($path in $paths) {
        # Do not invoke the Store execution aliases, even as a probe.
        if ($path -match '\\Microsoft\\WindowsApps\\(?:python[\d.]*|py)\.exe$') { continue }
        if (-not (Test-PythonRuntime -Path $path -InterpreterArgs $resolvedArgs)) { continue }
        $global:LASTEXITCODE = 2
        & $path @resolvedArgs -B -I $targetPath @Arguments
        exit $global:LASTEXITCODE
    }
    if ($pinned) {
        [Console]::Error.WriteLine("Pinned Python failed the 3.10+ probe. Check -Python.")
        exit 2
    }
}

[Console]::Error.WriteLine("The daily-upgrade entry requires Python 3.10 or newer, but no " +
    "supported interpreter was found on PATH. Make a supported Python " +
    "discoverable to this shell and retry.")
exit 2
