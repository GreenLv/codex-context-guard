# Daily upgrade entry

**For a supervised upgrade, keep Desktop open until the separate terminal says Ready.**
Follow [One normal quit](#one-normal-quit) or [中文操作说明](ONE_EXIT.zh-CN.md).
This opt-in workflow lives in this source checkout. It adds no background task or Hook to an installed plugin.

For 0.18.0 to 0.19.0, use the [stopped-host v1 route](../../docs/UPGRADE_0_19_0.md).
The runtime changes exceed the between-turns compatibility rule. Prepare
while Desktop is running, then quit Desktop before applying this upgrade.

Version 0.18.0 adds an optional between-turns route for
a strictly compatible stable-entry upgrade while Codex stays open. The
operator must wait for the current turn to end and pause new operations until
the switch finishes. The original stopped-host route remains available. The [acceptance report](https://github.com/GreenLv/codex-context-guard/releases/download/v0.18.0/context-guard-0.18.0-acceptance.json) identifies the exact-package and native-platform results.

`tools/validation/daily_upgrade.py` is the maintained operator entry for
routine upgrades of the daily HOME's `context-guard@codex-context-guard`
installation. It replaces the per-round, hand-assembled upgrade scripts: one
plan file drives prepare, resumable apply and repeatable verification, and
every result is bound to the exact plan, CLI, interpreter and artifact
identity that produced it.

It is deliberately different from `native_upgrade_acceptance.py`, which
serves isolated release acceptance and refuses the daily HOME. This entry
never impersonates that acceptance, never edits a consumed cache, never
deletes or disables a Hook, never copies credentials, and never creates a
login. Every host change goes through official Codex marketplace commands,
and Hook trust stays with the normal official review interface.

## Boundaries

- Stable identity only: the plan must name the stable entry
  `context-guard@codex-context-guard` in the stable marketplace. No
  per-version entries are created.
- No publication, no release artifact building, no cache repair. The tool
  consumes an already verified and extracted release ZIP as the marketplace
  source. The expanded directory must contain exactly the reviewed release
  files; extra files, including ignored runtime caches, refuse before install.
  Keep the operator's source checkout separate from this directory.
- No model calls, no trust bypass, no `--help` probing of unknown CLIs.
  Command readiness checks include a read-only launcher run that compares the Python identity, arguments and working directory with the expected values.

## Choose an upgrade route

The existing v1 plan selects the stopped-host route. The v2 plan selects the
optional between-turns route and requires a complete, retained and verified old
artifact in `old_artifact_dir`, in addition to the target artifact. It compares
the installed old files to that artifact and the old and new runtimes under a
strict compatibility rule. The target must be newer; existing or ambiguous
cache slots and unreviewed changes are refused. The official plugin add may
remove the old cache. The tool does not copy files into a consumed cache.

For a compatible version pair only, set the target to its verified newer
version. To form a v2 plan, use the fields in the v1 example below and change
`schema` to
`cg-daily-upgrade-plan/v2`, and add `transition_strategy` as `between-turns`
and `old_artifact_dir` as the absolute path to the retained verified old
release directory. Optional `drain_seconds` is an integer from 1 to 900;
the default is 120. This is a separate plan and batch, not a reinterpretation
of a v1 preparation. Run `--preflight-commands` and `--prepare` before the
switch. After the current turn ends, pause new operations and use `--apply`
or the same-batch `--resume`; keep the pause until the switch finishes.
The tool waits for old runtime activity to clear, performs official market
registration and plugin-add operations, and rechecks the installed state.
If activity is uncertain or the wait ends, follow the reported pending state.
Do not start another turn during the switch.

Normal Hook review may still be needed. A fresh-client Hook inventory does
not prove old-task continuation, actual new-task Hook execution or Desktop GUI
loading; these require separate observations. See the
[upgrade guide](../../docs/UPGRADE_0_18_0.md).

`--resume --wait [--wait-minutes N]` is the v1 stopped-host wait for Desktop to
exit. It is not accepted with a v2 between-turns plan; v2 uses its own bounded
activity drain and does not ask the host to exit.

## One normal quit

Use `--one-exit` for an enabled, versioned installation that needs a stopped-host upgrade.
Keep the old marketplace directory and both verified releases. The registered old release must match its installed files.
Prepare a [v1 plan](#stopped-host-v1-plan-file) with the current Desktop executable, the actual CLI executable and a newer target.
Use the standard plugin data directory under `~/.codex/plugins/data/context-guard-codex-context-guard`.
Keep the plan and results outside Git, the daily HOME and both release trees. Use an existing owner-private parent for a new batch directory.

For a new batch, check out the exact source commit from the accepted upgrade-tool report. Run `git rev-parse HEAD` to confirm the commit. The original v0.19.1 tag predates the locale and Store fixes. Keep the official release files separate and unchanged.

If the old tool stalled before switching, retain its batch. Start a new batch with the fixed tools only after confirming that the current installation matches the original preparation and no write was attempted (no `intent` in `apply-events.jsonl`). If a write began, recover with the original checkout and batch. If the state is uncertain or registration changed during the switch, stop and investigate before continuing.

Run **one** command from the source checkout after replacing the two paths.
If you already have a terminal independent of Desktop, omit `--open-terminal`.

```shell
tools/validation/run_daily_upgrade.sh daily --plan "/absolute/path/plan.json" --output "/absolute/private/new-batch" --one-exit --open-terminal
```

```powershell
& .\tools\validation\run_daily_upgrade.ps1 -Target daily -Arguments @('--plan', 'C:\Private\plan.json', '--output', 'C:\Private\new-batch', '--one-exit', '--open-terminal')
```

1. The first window reports the terminal request and returns 1 (pending). **Wait for Ready in the separate window.** If it never opens, keep Desktop running and use the same plan and batch in an independent terminal without `--open-terminal`.
2. Finish or hand off active work, quit Desktop normally and close any separate Codex CLI sessions. Leave the window open. The tool waits for Desktop, the pinned CLI and old Hooks to stop. It verifies a private backup, runs the official swap, then checks the original data, target files and fresh Hook inventory.
3. The tool requests a reopen only if it saw Desktop running and can identify the same signed app. Use `--no-reopen` to leave it closed. At `hook_trust_pending`, open Desktop if needed and review only the nine Hooks from the displayed source in **Settings → Hooks** or CLI `/hooks`. The terminal rechecks automatically. A successful result establishes fresh-client inventory and trust. Desktop loading and actual task execution require their own observations.

The wait for exit defaults to 60 minutes (`--wait-minutes 1` through `720`). Review waits up to 10 minutes by default (`--review-minutes 0` through `60`, with 0 returning immediately). Nothing is force-closed.
Short-lived processes can disappear between system checks. The tool rechecks these observations automatically. It still needs a fresh, definite result before switching.
If review times out, run the same command in an independent terminal without `--open-terminal`. An applied batch only verifies. A target already installed at the reviewed source also skips the swap.

| What the terminal reports | What to do |
| --- | --- |
| Readiness failed | Keep working. Check the plan, old files, Python, free space and private directory. A new Desktop path or changed signer needs review and a fresh batch. |
| Windows cannot confirm the running Desktop launch identity | Keep Desktop open. Add `--no-reopen` to the same command to retry without automatic launch. Open Desktop manually only when the tool says it is safe. |
| Process visibility still unknown after quitting | Keep clients closed and the original terminal open. Check process visibility and rerun the same batch once the system settles. |
| Interrupted during the swap | Keep clients closed. Correct the reported problem and resume the same batch with `--one-exit`. Its journal identifies completed commands and the verified backup. |
| Data check failed | Keep clients closed. Retain the source data and the entire batch. Investigate the difference before retrying `--one-exit`. No data is restored automatically. |
| Disabled, mixed, missing or unknown Hooks, or failed parity | Check the source and latest verification before reopening. Do not grant trust to resolve a source mismatch. |
| Verified | Use Desktop normally. No additional quit is needed. |

Only a same-path, same-publisher Desktop update can be rebound automatically before apply starts.

On macOS, leave Terminal in your usual language. The process check reads the start time from the system and keeps non-ASCII paths readable.

On Windows, one Store package can register several launch IDs for the same executable. Before asking you to quit, the tool checks which ID the running Desktop uses. It never chooses a hidden entry, even if it is the only one. With `--no-reopen` or an already closed Desktop, it needs no launch ID selection. The batch pins a digest of the registration for that executable and checks it again on recovery and before each change. An old file left on disk after a Store update is insufficient.

The supervisor never chooses a new executable from a previous receipt. It fixes the working directory to this checkout and carries the selected Python into the independent terminal.
To pin Python explicitly, put `--python /absolute/path/to/python` before `daily` on POSIX, or add `-Python 'C:\Path\python.exe'` before `-Target` in PowerShell. A failed pin stops the run.

Keep the batch private. `guard-data-N.zip` contains sensitive plugin data. Only an archive with its matching verified `guard-data-N.json` is recovery evidence. The check covers relative names, empty directories and file bytes. It does not preserve all filesystem metadata or restore data automatically.
The source and backup are compared just before the first change and again after installation, before reopening. The second check produces `one-exit-data.json`. Subsequent verification checks that record and leaves new task data alone.
The batch also retains `one-exit.json`, any terminal launcher, the original apply journal and numbered verification and `one-exit-result` receipts. Use the same checkout for recovery.

## Stopped-host v1 plan file

Write a JSON plan outside the repository, for example as private local
state (never commit it):

```json
{
  "schema": "cg-daily-upgrade-plan/v1",
  "entry": "context-guard@codex-context-guard",
  "marketplace": "codex-context-guard",
  "target_version": "0.19.0",
  "artifact_dir": "/absolute/path/to/extracted-release",
  "cwd": "/absolute/path/to/an/existing/directory",
  "desktop_executable": "/absolute/path/to/the/Codex/Desktop/binary",
  "sandbox_markers": [],
  "cli": "/absolute/path/to/codex"
}
```

- `artifact_dir` must be a complete release root whose reviewed distribution
  manifest matches its bytes and whose `plugin.json` version equals
  `target_version`.
- `desktop_executable` is the exact Desktop host binary path. Host
  identification matches this exact executable identity plus parent-child
  links — never a process name and never a `--host-stopped` declaration.
- `sandbox_markers` are exact executable paths of sandbox helpers. They are
  recorded and never treated as the Desktop host; they do not gate the swap.
  Leave this list empty when no helper identity has been verified.
- `cli`, `expected_cli_version` and `data_dir` are optional. If you specify `data_dir`, the tool observes retention with `--policy show`.
  The supervised route backs up the standard data directory even if you omit the field. It refuses a different `data_dir`.
  Neither route changes automatic cleanup defaults. If supplied, `expected_cli_version` must equal the exact output of the selected CLI's `--version` on this machine.

## Stopped-host v1 phases

The macOS/POSIX sh and Windows PowerShell launchers probe every candidate, including versioned names.
The first verified Python 3.10+ runs the upgrade entry once with `-B -I`.

```shell
tools/validation/run_daily_upgrade.sh daily --plan PLAN --output OUTPUT ACTION
tools/validation/run_daily_upgrade.ps1 -Target daily -Arguments @("--plan", "PLAN", "--output", "OUTPUT", ACTION)
```

Choose an existing owner-private results parent outside the repository,
daily HOME and target artifact. `OUTPUT` names a new child directory there;
prepare creates that child exclusively. Existing receipts are never
replaced. Apply resumes in the prepared batch, and each verify writes a new
numbered receipt. For example, after writing the private plan:

```shell
plan="/absolute/path/to/plan.json"
batch="/absolute/path/to/private-results/batch-0173"
tools/validation/run_daily_upgrade.sh daily --plan "$plan" --output "$batch" --preflight-commands
tools/validation/run_daily_upgrade.sh daily --plan "$plan" --output "$batch" --prepare
# Finish or hand off dependent tasks and quit Desktop before replacing its installation.
tools/validation/run_daily_upgrade.sh daily --plan "$plan" --output "$batch" --apply
tools/validation/run_daily_upgrade.sh daily --plan "$plan" --output "$batch" --verify
```

```powershell
$plan = 'C:\Path\plan.json'
$batch = 'C:\Path\PrivateResults\batch-0173'
$entry = '.\tools\validation\run_daily_upgrade.ps1'
& $entry -Target daily -Arguments @('--plan', $plan, '--output', $batch, '--preflight-commands')
& $entry -Target daily -Arguments @('--plan', $plan, '--output', $batch, '--prepare')
# Finish or hand off dependent tasks and quit Desktop before replacing its installation.
& $entry -Target daily -Arguments @('--plan', $plan, '--output', $batch, '--apply')
& $entry -Target daily -Arguments @('--plan', $plan, '--output', $batch, '--verify')
```

When prepare reports `already_current`, omit apply and run verify directly.
Normal Hook review may be needed between apply and a successful verify.

1. `--preflight` — read-only readiness: pinned executable identities with
   digests, the current official installation state via marketplace and
   scoped plugin readbacks, artifact manifest verification, an optional
   retention-policy observation and a host process inventory. This standalone
   action creates its own output directory; use a separate directory from the
   later prepare/apply/verify batch.
2. `--preflight-commands` — the same, plus side-effect-free probes of the
   exact command families a run can issue. Never reaches a trust step and
   never probes with `--help`.
3. `--prepare` — binds the subject and decides the swap requirement. If an
   installation exists and the Desktop host is running (or its state is
   unknown), the result explains exactly why the swap needs the host
   stopped. When the installed version already equals the target, prepare
   reports `already_current` and nothing is swapped.
4. `--apply` — the swap. Requires the host observed absent (by exact
   executable identity, with zero unreadable Desktop candidates) whenever an
   existing installation is being replaced. Stages run through official
   commands — marketplace remove, marketplace add of the verified artifact,
   plugin add, closing readbacks — and each destructive stage writes a
   durable intent event to `apply-events.jsonl` before it runs and a fact
   event afterwards. If a run is interrupted, re-run the same apply command:
   every stage is reconciled against official readbacks first, so completed
   work is never repeated, a marketplace that already moved is skipped, and
   a registration that changed outside the batch is refused. An official
   add whose summary is unreadable is recorded (`summary_parse_failed`) and
   judged by the scoped list readback, not retried.
5. `--verify` — fresh official readbacks, exact artifact parity between the
   plan artifact and the installed cache, and a read-only fresh-client Hook
   probe (initialize + `hooks/list` over the official app-server transport,
   no model turn) that records which Hook sources a brand-new client
   actually loads. The verdict requires the exact nine events, one row each,
   plugin source, no inventory errors or warnings, trusted and enabled rows
   and an enabled official readback. Statuses: `passed`,
   `hook_trust_pending` (review the nine Hooks through CLI `/hooks`, or
   Desktop's Review hooks / Settings > Hooks),
   `hook_inventory_incomplete` (missing, duplicate, unknown-event,
   wrong-source or flagged rows — never a pass), `restart_required` (a fresh
   client still loads the old source), `loaded_none` (no Context Guard Hook
   sources observed), `loaded_unknown` (probe failed; never reported as a
   pass). Every verify re-measures the live machine — a prior
   receipt, passed or not, is a historical result and never substitutes for
   current state; each run records its verdict in the next exclusive
   numbered receipt (`verify.json`, `verify-2.json`, …) and prior receipts
   are never replaced. Re-running the same verify command after an operator
   step is therefore the intended resume; destructive apply stages are the
   only resume-once work.

Exit codes: `0` completed; `1` pending, including an observation gap or
non-passing verify; `2` refused inputs or an execution error. Inspect the
reason and saved journal/readbacks before deciding what to do. Correct
refused inputs or unavailable prerequisites first. Resume an interrupted
apply with the same command only when its bound inputs still match; a
nonzero exit does not mean that no stage changed. After completed apply or
`already_current`, continue with verify rather than reinstalling. A failed
or pending verify can be repeated after its cause is resolved; an explicitly
selected `--verify-output` needs a new filename on the next attempt.

## Stopped-host continuation and controlled rebinding

Two dispatcher actions remove the remaining hand-assembly between stages.
Neither adds its own identity rule: every stage still re-derives its subject
and refuses drift exactly like the directly typed command.

- `--resume` — one same-command continuation over the batch's receipts. With
  no prepare receipt it prepares; an unapplied prepared batch is applied
  (the host-absent gate still answers with its one precise instruction when
  the Desktop host is running); and every arrival verifies. Re-running the
  same `--resume` command after each operator step therefore completes the
  whole batch — prepare, apply, verify — without re-typing per-stage
  commands or re-deriving arguments. Exit `1` means one precise operator
  step is pending (quit the host, review the Hooks); exit `2` means a
  refusal that the typed commands would have produced identically.
- `--resume --wait [--wait-minutes N]` — the same continuation with a
  bounded in-process wait: when apply answers that the Desktop host must be
  observed absent, the process polls the read-only pinned-executable
  inventory until the host has actually exited (default ceiling 60 minutes,
  maximum 720, poll every 15 seconds) and then retries apply itself, whose
  fresh apply-time inventory remains the deciding gate. Nothing is ever
  closed or signalled and unrelated processes never gate the wait; Hook
  trust still goes through the official review interface afterwards. The
  batch receipts are the persistence layer — killing the wait loses
  nothing, and the same command resumes.
- `--rebind` — controlled host re-identification for an unstarted
  batch. When the only change after preparation is the pinned desktop
  executable's bytes (the host auto-updated in place at the same path),
  rebind re-derives the full preflight subject, records the judgment in an
  exclusive `rebind.json` audit receipt, keeps every prior receipt
  untouched, and writes the next numbered prepare receipt (`prepare-2.json`,
  …) bound to the new host identity. Continue with the same `--resume`
  command — it picks the newest audited prepare receipt automatically, as does `--verify` when no receipt was specified. The
  apply receipt records which prepare receipt it consumed.

  A numbered prepare receipt is adoptable only when its rebind audit binds
  both the receipt name and the subject digest; the audit is written after
  its receipt, so an interrupted rebind leaves an orphan that resume, apply
  and verify refuse to adopt, and re-running `--rebind` writes the next
  exclusive pair from the last audited receipt. An audit whose target
  receipt has been removed refuses everywhere.

  Rebinding also re-audits provenance: both the prepared host and the
  changed host bytes must carry a verified platform publisher signature.
  On macOS the identity must pass an explicit trust-anchor requirement
  (`codesign --verify --strict --test-requirement '=anchor apple generic
  and anchor trusted and certificate leaf[subject.OU] = "TEAM"'`, with the
  team identifier strictly format-validated) — `--verify` alone or a
  self-reported `TeamIdentifier` string is not accepted, and the rebind
  evaluates the requirement against the prepared publisher identity. On
  Windows the boundary is a Valid Authenticode status with the same
  certificate thumbprint; certificate rotation changes the thumbprint and
  is refused, never auto-allowed. Any unverifiable signature refuses.

  Any other input change (CLI, artifact, plan, helper closure, interpreter,
  sandbox markers) refuses with its own category, because those require a
  re-reviewed plan and a fresh batch. A batch whose apply already began is
  never rebound: recover it by its original journal.

```shell
tools/validation/run_daily_upgrade.sh daily --plan "$plan" --output "$batch" --resume
tools/validation/run_daily_upgrade.sh daily --plan "$plan" --output "$batch" --rebind
```

```powershell
& $entry -Target daily -Arguments @('--plan', $plan, '--output', $batch, '--resume')
& $entry -Target daily -Arguments @('--plan', $plan, '--output', $batch, '--rebind')
```

A tool update between preparation and continuation (this file's own commit
changing `daily_upgrade.py`) is helper-closure drift: both `--resume` and
`--rebind` refuse it, and the fallback is a new batch directory with a fresh
read-only prepare reusing still-valid test and acceptance evidence.

## What stays manual

Only what the platform actually requires of a human:

- For the stopped-host v1 route, quit the Codex Desktop host before replacing
  an existing installation. Apply waits for an observed host-absent state.
- For the between-turns v2 route, keep Codex open, wait for the current turn to
  finish, and pause starting new operations through the switch. The tool
  checks compatibility and drains old runtime activity; active or uncertain
  activity keeps the switch pending. Official add may remove the old cache.
- Hook trust after the swap, through CLI `/hooks` or Desktop's Review hooks /
  Settings > Hooks.
- Credential copies stay governed by existing permissions; the tool never
  outputs or transfers credentials and never creates a login in isolation.

## Official same-entry refresh semantics (macOS fixtures, 2026-11-14–15)

A controlled isolated-HOME fixture ran the real installed CLI (0.169.0) and
recorded what each official route does to the version cache slot and the
fresh-client Hook inventory (`cg-daily-loaded-probe/v1` receipts, private):

- `codex plugin marketplace upgrade <name>` exists but refuses non-Git
  marketplaces ("not configured as a Git marketplace"). The verified local
  artifact route this tool drives therefore has no official `upgrade`
  subcommand; refresh for a local source is add/remove based only.
- A bare official re-add of the same version replaces its slot directory
  (new inode, fresh install). A separate 0.17.3 → 0.17.4 control kept the
  registered local source directory and used no remove command: the old
  107-file cache was intact immediately before `plugin add` and absent
  immediately afterwards, before any following list call. The new slot had
  110 files. This CLI/local-source route removed the old cached bytes; the
  fixture did not establish whether a compatible runtime could safely continue
  an old task. The control used an unpublished candidate's reviewed distribution
  files, not the final ZIP, and is not final-artifact acceptance.
- `plugin marketplace remove` retires the registration; the slot directory
  remained on disk in the fixture, and the following re-add created a fresh
  slot — consistent with the resumable apply's readback-driven staging.
- The original isolated home never granted Hook trust. Its fresh-client
  inventories showed nine enabled but untrusted Hooks before and after each
  operation; that does not test migration of an existing trust decision.
  Hook review remains in the official interface.
- The macOS Desktop host observed in daily use lives inside
  `ChatGPT.app`'s versioned `Codex Framework.framework` tree, so a host
  auto-update can change the pinned executable's **path**, not only its
  bytes. `--rebind` deliberately refuses a path change (the plan pin moved);
  the operator writes a new plan and starts a new batch, reusing still-valid
  test and acceptance evidence.

These observations do not establish running-Desktop loading or old-task
continuity. The [official local-plugin guide](https://developers.openai.com/plugins/build/plugins)
also instructs users to restart the desktop app after changing a local plugin.
Those observations apply to the tested fixture and do not establish the later
between-turns route or its old-task continuity. The v1 route retains its
host-absent apply gate. The v2 route instead requires the
explicit between-turns pause, strict compatibility and activity drain described
above; its exact-artifact and native acceptance are separate subjects.

## Records and limitations

The standalone preflight directory keeps `preflight.json`. An upgrade batch
keeps `prepare.json`, any controlled rebind records (`rebind.json`,
`rebind-2.json`, …, and their numbered `prepare-2.json`, … receipts), any
apply journal/receipt (`apply-events.jsonl`,
`apply.json`) and the numbered verify receipts
(`verify.json`, `verify-2.json`, …), plus the probe journal
`probe/loaded/loaded-N/rpc.jsonl`. Every subject binds the digests of the tool, its
executed helper closure (`scripts/`, `tools/validation/`,
`tools/guard_state_migration.py`), the platform launchers and the pinned
process-enumeration executables, so any helper drift between phases is
refused. Results contain host-local paths and process
facts and are private to the operator; never commit them. The fresh-client
probe observes only what a new client would load; it cannot prove what the
already-running Desktop has in memory or whether an old task continues. The
stopped-host route requires the host absent; the between-turns route instead
uses its explicit pause, compatibility checks and activity drain. Sandbox services observed at swap time are
recorded in the apply result. Process identification on macOS uses `ps` plus
libproc executable paths and treats other-user unreadable processes as
kernel-family; on Windows it walks one complete Toolhelp snapshot (`PROCESSENTRY32W`,
no elevation, all sessions): a snapshot image basename that differs from
every pinned candidate basename — after the truncation and shape guards —
is negative evidence only for those exact pinned images; same-name rows
get a second-snapshot PID-reuse confirmation and then a bounded
`QueryFullProcessImageName` full-path read, and unreadable, truncated,
shape-anomalous or incomplete-walk observations keep Desktop candidacy
when they have not excluded the Desktop image, forcing status `unknown`.
An unreadable sandbox
candidate with a different image basename is recorded as unverified and
does not become a Desktop candidate; a matching basename remains unknown.
WMI names never participate.
