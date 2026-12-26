# Upgrade from 0.19.1 to 0.19.2

[简体中文](UPGRADE_0_19_2.zh-CN.md)

[Release files](https://github.com/GreenLv/codex-context-guard/releases/tag/v0.19.2) · [Acceptance report](https://github.com/GreenLv/codex-context-guard/releases/download/v0.19.2/context-guard-0.19.2-acceptance.json)

No session migration is needed. This guide uses one normal exit after the tool reports Ready. Keep your usual terminal language on macOS. On Windows the tool identifies the running launch entry before you quit. Add `--no-reopen` to reopen Desktop yourself. Finish any interrupted write with the version that staged it.

**Keeping Desktop open?** See the [between-turns requirements](https://github.com/GreenLv/codex-context-guard/blob/v0.19.2/tools/validation/DAILY_UPGRADE.md#choose-an-upgrade-route). Use a separate v2 plan only if the old installation matches its verified release and both runtimes pass the strict compatibility check. Wait for the current turn to end and pause new operations until the switch finishes. The v1 plan below uses a normal exit.

## Check your installation

Use this guide on macOS and Windows with the default Codex directory for your account, `~/.codex`. In the terminal you will use, check `printenv CODEX_HOME` on macOS or `$env:CODEX_HOME` in PowerShell. Empty output is normal. If the variable names a different directory or your client uses another directory, stop here. The upgrade tool always uses the default directory.

Run `codex plugin list --json`. Continue if you find one enabled `context-guard@codex-context-guard` entry at 0.19.1.

- If 0.19.2 is already installed, use only steps 3 and 4 of the [installation guide](../README.md#install-with-codex). Get the installed directory from `installedPath` in the original response or `installed_after.cache_path` in a matching upgrade report. If neither is available, open `/hooks` in a new CLI task. When all nine sources agree, use the directory above `hooks/hooks.json`. If the path or version is unclear, stop before trusting the Hooks.
- For a disabled or duplicate entry, stop and resolve which installation owns the task data. Preserve the disabled state.
- For an earlier version, consult the [0.19.1 guide](UPGRADE_0_19_1.md) and its earlier links. For a first installation, follow the [quick start](../README.md#install-with-codex).

## Prepare the files

1. Keep the verified 0.19.1 ZIP and its registered marketplace directory. The official switch can remove the old installed cache. The supervised route below saves and verifies a private backup of the plugin data. Leave the backup outside Git and keep Codex login files out of it.
2. Download `context-guard-0.19.2.zip` from the release files. Compare the SHA-256 with the published asset digest using `shasum -a 256 FILE` on macOS or `Get-FileHash FILE -Algorithm SHA256` in PowerShell. Replace `FILE` with the ZIP path. If it matches, extract the ZIP into a new directory. Keep that directory as the marketplace source and leave it free of extra files.
3. From a separate directory, clone the tagged source with `git clone --branch v0.19.2 --single-branch --depth 1 https://github.com/GreenLv/codex-context-guard.git guard-0192-source`. Enter that checkout and run `git rev-parse HEAD`. Compare the output with `source_commit` in the release acceptance report before running the upgrade tool.
4. With Desktop still open, identify its main executable in Activity Monitor on macOS or Task Manager on Windows. Replace `PID` with its process ID in `ps -ww -p PID -o comm=` or `(Get-Process -Id PID).Path`. Use the actual Desktop executable, separate from the CLI and background helpers. Identify the CLI with `command -v codex` or `Get-Command codex -CommandType Application`. Use Python 3.10 or newer.

Create a private plan file outside the checkout, the extracted ZIP and the Codex directory. Replace the example paths with actual absolute paths. JSON accepts forward slashes on Windows. The tool uses the CLI on PATH when you omit `cli`.

```json
{
  "schema": "cg-daily-upgrade-plan/v1",
  "entry": "context-guard@codex-context-guard",
  "marketplace": "codex-context-guard",
  "target_version": "0.19.2",
  "artifact_dir": "/absolute/path/to/extracted-release",
  "cwd": "/absolute/path/to/existing-directory",
  "desktop_executable": "/absolute/path/to/Desktop-executable",
  "cli": "/absolute/path/to/codex",
  "sandbox_markers": []
}
```

## Switch after one normal exit

Use a terminal that stays open when Codex Desktop quits. On each platform, run the following command from the source checkout. Choose an existing private results directory outside the checkout, the Codex directory and both marketplace directories. `new-batch` is a child directory that does not yet exist. If you need the tool to ask for a separate terminal, add `--open-terminal` and use the new window.

```sh
tools/validation/run_daily_upgrade.sh daily --plan "/absolute/path/to/plan.json" --output "/absolute/private/new-batch" --one-exit
```

```powershell
& .\tools\validation\run_daily_upgrade.ps1 -Target daily -Arguments @('--plan', 'C:\Private\plan.json', '--output', 'C:\Private\new-batch', '--one-exit')
```

1. Wait for **Ready** in the separate terminal. If readiness fails, keep working and check the reported cause.
2. Finish or hand off active work, quit Desktop normally and close any CLI sessions using the old installation. Leave the separate terminal open. The tool waits for the old client and its Hooks to stop. It verifies a private data backup, switches through Codex's official marketplace commands, and checks the data and newly installed files before requesting a reopen.
3. If the report says `hook_trust_pending`, use Desktop **Settings → Hooks** or CLI `/hooks`. Review the nine Hooks from `hooks/hooks.json` under the reported `installed_after.cache_path`. If any source differs, stop and investigate. When the sources match, use the normal review interface. The waiting terminal rechecks the same batch.

If the wait times out or the terminal closes, inspect the newest report in the same batch. After resolving its finding, rerun the same command in an independent terminal with the same plan and batch. An applied batch verifies without installing again. Keep the original receipts. For separate prepare, apply and verify commands, see the [stopped-host steps](https://github.com/GreenLv/codex-context-guard/blob/v0.19.2/tools/validation/DAILY_UPGRADE.md#stopped-host-v1-phases).

A passed verification shows one enabled target entry, matching installed files and nine trusted, enabled Hooks in a fresh client. To check your usual client, [try a fresh task](../README.md#try-it) there. An inventory alone cannot show that a Hook ran or that an existing task resumed.

## Recover safely

Keep the old ZIP, old marketplace directory and verified plugin-data backup. If the switch stops at an error, inspect the latest receipt before reopening or retrying. Avoid editing the installed cache. If rollback is necessary, stop active writers, preserve new data separately and use the matching pre-upgrade data and old release through official marketplace commands. Finish any pending write with its original runtime.
