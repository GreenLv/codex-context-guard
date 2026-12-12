# Upgrade from 0.18.0 to 0.19.0

[简体中文](UPGRADE_0_19_0.zh-CN.md) · [Release files](https://github.com/GreenLv/codex-context-guard/releases/tag/v0.19.0)

First confirm that Codex uses the default directory for this operating system account, `~/.codex`. In the terminal you will use, check `printf '%s\n' "${CODEX_HOME-}"` on macOS or `$env:CODEX_HOME` in PowerShell. An unset variable is normal. If it names a different directory or your client uses a custom directory, stop here. The upgrade tool always targets the default directory and ignores that override.

Run `codex plugin list --json` in that same terminal. Check the version, entry count and enabled state.

- **One enabled 0.18.0 entry.** Use this guide for `context-guard@codex-context-guard` if you can identify the Desktop executable. The tool requires this file even if you use only the CLI.
- **Already on 0.19.0.** Check the entry and installed files in the [installation instructions](../README.md#install-with-codex). Skip `plugin add`. If you no longer have `installedPath`, use `installed_after.cache_path` from a matching verification report. You can also check the Context Guard source in a fresh CLI task with `/hooks`. When all nine sources agree, the directory above `hooks/hooks.json` is the installed root. Stop if the source or version is unclear.
- **Disabled or duplicate entries.** Preserve the disabled state. Resolve any duplicate entries before upgrading.
- **Earlier version or first install.** Consult the [0.18.0 guide](UPGRADE_0_18_0.md) for the earlier upgrade paths. New users can go to the [quick start](../README.md#install-with-codex).

This guide covers the macOS and Windows Desktop installations described below. This upgrade changes the runtime. You can prepare while Desktop is open. Before switching, finish or hand off tasks that still rely on the old Hooks, quit Desktop and end CLI operations using this installation. The between-turns option does not cover this upgrade.

## Prepare

1. Retain the verified old ZIP and its marketplace directory. When no process is writing to it, save a private recovery copy of the plugin data directory, normally `~/.codex/plugins/data/context-guard-codex-context-guard`. Keep it separate from the source and release files. If the directory is missing or ambiguous, [identify the data root](SESSION_STORAGE.md) before continuing. Keep the backup limited to plugin data and exclude Codex login files. The official installation may remove the old cache.
2. Download `context-guard-0.19.0.zip` from the release files. Compare its SHA-256 with the release asset digest. Replace `FILE` with the ZIP path. On macOS run `shasum -a 256 FILE`, on Linux run `sha256sum FILE`, and in PowerShell run `Get-FileHash FILE -Algorithm SHA256`. If they match, extract the ZIP into a new permanent directory and keep it as the marketplace source.
3. Get the [upgrade tool](https://github.com/GreenLv/codex-context-guard/blob/v0.19.0/tools/validation/DAILY_UPGRADE.md) from the tagged source. From a separate directory, run the commands below one at a time. Stop on any error. Compare the final commit ID with `source_commit` in the [release acceptance report](https://github.com/GreenLv/codex-context-guard/releases/download/v0.19.0/context-guard-0.19.0-acceptance.json). Continue only if they match. Keep the extracted ZIP directory free of extra files.

```shell
git clone --branch v0.19.0 --single-branch --depth 1 https://github.com/GreenLv/codex-context-guard.git guard-019-source
cd guard-019-source
git rev-parse HEAD
```

### Identify the executables and write the plan

With Desktop open, find its main application process in Activity Monitor on macOS or Task Manager on Windows. Replace `PID` with its numeric process ID in `ps -ww -p PID -o comm=` on macOS or `(Get-Process -Id PID).Path` in PowerShell. Check that the absolute path is the main Desktop executable. A helper, command-line client or application directory will not work. Stop if you cannot confirm the path.

The tool looks up the `codex` application on PATH. Check it with `command -v codex` or `Get-Command codex -CommandType Application`. If needed, specify a `cli` field with the absolute path to the verified CLI. Create a private JSON plan outside the checkout, Codex directory and extracted ZIP directory. Replace the examples with absolute paths. JSON accepts forward slashes on Windows. Leave `sandbox_markers` empty unless you have identified the helpers.

```json
{
  "schema": "cg-daily-upgrade-plan/v1",
  "entry": "context-guard@codex-context-guard",
  "marketplace": "codex-context-guard",
  "target_version": "0.19.0",
  "artifact_dir": "/absolute/path/to/extracted-release",
  "cwd": "/absolute/path/to/existing-directory",
  "desktop_executable": "/absolute/path/to/actual/Desktop-binary",
  "sandbox_markers": []
}
```

Choose an existing private results parent outside the checkout, Codex directory and extracted release. The batch path below is a new child that does not yet exist. Run the launcher from the source checkout. The readiness check writes to a separate new directory ending in `-preflight`. Keep the same plan and batch for all subsequent steps. Continue only when each command succeeds.

On macOS or POSIX shell, replace the sample paths and run the following commands.

```sh
plan="/absolute/path/to/private-plan.json"
batch="/absolute/path/to/private-results/batch-0190"
tools/validation/run_daily_upgrade.sh daily --plan "$plan" --output "$batch-preflight" --preflight &&
tools/validation/run_daily_upgrade.sh daily --plan "$plan" --output "$batch" --preflight-commands &&
tools/validation/run_daily_upgrade.sh daily --plan "$plan" --output "$batch" --prepare
```

On Windows PowerShell, replace the sample paths and run the following commands.

```powershell
$plan = 'C:\Path\To\PrivatePlan.json'
$batch = 'C:\Path\To\PrivateResults\batch-0190'
$entry = '.\tools\validation\run_daily_upgrade.ps1'
& $entry -Target daily -Arguments @('--plan', $plan, '--output', ($batch + '-preflight'), '--preflight')
if ($LASTEXITCODE -ne 0) { throw 'Readiness check did not succeed' }
& $entry -Target daily -Arguments @('--plan', $plan, '--output', $batch, '--preflight-commands')
if ($LASTEXITCODE -ne 0) { throw 'Command preflight did not succeed' }
& $entry -Target daily -Arguments @('--plan', $plan, '--output', $batch, '--prepare')
if ($LASTEXITCODE -ne 0) { throw 'Preparation did not succeed' }
```

If preparation reports `already_current`, skip the switch and verify the same batch. If the entry, files or host cannot be identified, resolve the reported finding before switching.

## Switch and verify

Quit Desktop and finish CLI activity using the old installation. From the separate terminal, apply the prepared batch. If you open a new terminal, return to the same source checkout and set the path variables again.

```sh
tools/validation/run_daily_upgrade.sh daily --plan "$plan" --output "$batch" --apply
```

```powershell
& $entry -Target daily -Arguments @('--plan', $plan, '--output', $batch, '--apply')
```

If interrupted, inspect the saved phase and follow the tool's instructions. Continue the same batch with `--resume` when instructed. Avoid repeating the installation or modifying an existing cache by hand. A nonzero exit does not prove that no installation stage occurred.

Verify the same batch. Read the private report at the path printed as `receipt`.

```sh
tools/validation/run_daily_upgrade.sh daily --plan "$plan" --output "$batch" --verify
```

```powershell
& $entry -Target daily -Arguments @('--plan', $plan, '--output', $batch, '--verify')
```

A `passed` result confirms the enabled target entry, file parity and a fresh client's nine trusted, enabled Hooks. If the status is `hook_trust_pending`, find `installed_after.cache_path` in the report. Open CLI `/hooks` or Desktop **Review hooks**. Review the nine Hooks from `hooks/hooks.json` under that directory, then repeat `--verify` with the same batch. Stop if the source differs. Exit code 1 means pending. Exit code 2 means the request was refused or an error occurred. Check the cause before continuing.

Verification checks the Hook inventory without a model turn. It does not establish actual Hook execution in a task, Desktop loading, or old-task continuity. You can try the [recovery example](../README.md#try-it) in your client, but that observation alone does not identify the executing Hook. A source-bound execution check requires separate observation of Hook start and completion events tied to the task and installed source. See [local acceptance](LOCAL_ACCEPTANCE.md) for the release evidence and its boundaries.

## Recover safely

If saving a request was interrupted, keep its session with the matching runtime until recovery finishes. Do not restore older code over live 0.19.0 state. The older runtime cannot finish a pending 0.19.0 write and may reject new records. If rollback is necessary, stop writers, preserve the new data separately and use the verified earlier release with the matching pre-upgrade data through the official installation route.
