# Compatibility and Verification Status

The newest section describes the current release. Older version sections retain
their original compatibility and acceptance boundaries; a pending item in a
historical section describes that point in time.

## 0.19.2 — 2026-12-26

Python 3.10 or later is still required. From 0.19.1, use the [upgrade guide](UPGRADE_0_19_2.md) for one normal exit or a separately verified between-turns switch. A switch with Desktop open requires a retained old artifact, strict file parity and a pause between turns. Normal Hook review may still be required.

## 0.19.1 — 2026-12-25

Version 0.19.1 keeps Python 3.10 or newer, the existing task state format and
all nine Hook events. Upgrading from 0.19.0 requires no session migration.
Finish any pending write with the runtime that staged it before upgrading.

The [upgrade guide](UPGRADE_0_19_1.md) uses the stable marketplace entry and a
stopped-client switch on macOS and Windows. Changes to Stop interpretation
exceed the version-only rule for upgrades while Codex stays open. Normal Hook
review may be needed after switching. See [local acceptance](LOCAL_ACCEPTANCE.md)
for the scope and status of package, host and task checks.

## 0.19.0 — 2026-12-13

Version 0.19.0 keeps the Python 3.10+ standard-library runtime and all
nine Hook events. Ordinary tools keep their existing approvals. Unsupported
diffs and missing readbacks leave edits unverified. A transcript over
64 MiB, conflicting results or an incomplete last line cannot certify
a terminal result.

The runtime changes exceed the version-only compatibility rule for a
between-turns switch. From 0.18.0, use the [stopped-client route](UPGRADE_0_19_0.md).
Preserve the session and its matching runtime if a prompt transaction
is pending. An older writer cannot reconcile that transaction and may
reject a new completion record. Keep new sessions separate from any
pre-upgrade recovery copy. The [acceptance record](LOCAL_ACCEPTANCE.md)
describes the limits of each client check.

## 0.18.0 — 2026-11-15

The optional between-turns route is intended for a compatible existing stable-entry installation. The tool compares the installed old files with a retained verified old artifact and checks the new runtime. Pause starting new operations after the current turn ends and keep that pause through the switch. The official plugin add may remove the old cache; compatibility, a stable identity and an unchanged data root do not alone prove that an existing task continued.

The stopped-host route remains available. Hook review may be needed through the normal official interface. A fresh CLI Hook inventory, successful execution in the old task, actual new-task Hook execution and Desktop GUI loading are separate observations. The [acceptance report](https://github.com/GreenLv/codex-context-guard/releases/download/v0.18.0/context-guard-0.18.0-acceptance.json) identifies the exact package and native-platform results. See the [upgrade guide](UPGRADE_0_18_0.md).

## 0.17.3 — 2026-11-14

This release adds an operator tool for the existing stable entry,
`context-guard@codex-context-guard`. It runs from the source checkout on
Python 3.10 or newer, through POSIX sh or PowerShell 5.1/7. Native tool
results are recorded in the [acceptance report](https://github.com/GreenLv/codex-context-guard/releases/download/v0.17.3/context-guard-0.17.3-acceptance.json). Existing 0.17.2 task-state and cleanup behavior is
unchanged; no state migration is introduced.

The tool requires the actual Desktop host to be stopped before replacing an
existing installation. A fresh-client Hook inventory does not identify code
already held by an existing Desktop process. Normal Hook trust remains a
separate official review. See the [upgrade guide](UPGRADE_0_17_3.md).

## 0.17.2 — 2026-11-11

0.17.2 changes retention behavior for every data root: with no retention
policy configured, SessionEnd dispatches a bounded background maintenance
pass automatically (30-day threshold, 7-day recoverable quarantine, then
permanent purge). Roots that never configured a policy therefore start
automatic maintenance without further configuration. Roots with an explicit
enabled 0.17.x policy now also get unattended background applies (previously
only their scheduler entry or manual apply ran); a root that wants maintenance disabled must run `cleanup --maintenance-disable` once, which writes a durable
opt-out honored by all later versions. A 0.17.1 `--maintenance-disable`
removed only its scheduler entry and left no durable marker, so that act
alone cannot suppress the automatic path. Explicit `enabled=false` policies,
custom periods, and `purge_enabled=false` keep working verbatim. A corrupted,
unreadable or boundary-failing policy disables everything (fail closed). The
new `.locks` bookkeeping objects (`cg-retention-optout/v1`,
`cg-retention-trigger/v1`, `cg-retention-trigger-claim/v1`) are ignored by
older runtimes; an old runtime's `cleanup` command keeps its own preview
behavior. Schema 13, Stop protocol 5.0.0 and all nine Hooks are unchanged.

## 0.17.1 — 2026-11-09

0.17.1 reads schema 13 records written by 0.14–0.17.0 without converting
them. If you switch plugin entries, each entry still has its own data root.
Use the optional copy tool below if you want supported records in the new
root. The release uses the stable `codex-context-guard` marketplace identity,
Stop protocol 5.0.0 and all nine Hooks. Ordinary tools continue to use Codex's
existing permissions.

- Routes maintained for native verification include the public 0.16.1 identity
  (`codex-context-guard-v016`) and its local wrapper (`codex-context-guard-v0161`)
  moving to the stable identity, the stable identity upgrading in place
  (0.17.0 → 0.17.1), and the
  historical 0.15.1 route under its declared contract. Which cache objects an
  official operation removes or replaces remains an observation recorded per
  run; the product never assumes a same-name upgrade preserves historical
  caches.
- Private task state gains a supported repository tool for moving
  `sessions-v2` sessions between identity data roots on one host. It is
  read-only by default; apply is explicit, copy-only under lifecycle locks,
  and same-id conflicts with different content are isolated outside the data
  root instead of being overwritten by timestamps. Legacy `sessions` trees
  are never migrated and continue under their original runtime; an active
  legacy task finishes under its original loaded runtime before its HOME's
  daily entry changes. State copy success alone is not loaded-behavior
  evidence.
- The performance contract and thresholds are unchanged. The local acceptance record
  separates native macOS and Windows, exact-artifact installation and upgrade,
  migration and recovery drills, CI, HOL and public release evidence.
  [Local acceptance](LOCAL_ACCEPTANCE.md).

## 0.17.0 — 2026-11-06

Public availability is determined by [GitHub Release readback](https://github.com/GreenLv/codex-context-guard/releases). Schema 13, Stop protocol 5.0.0, all nine Hooks and the default business-tool path without execution approval remain unchanged. Session data is not migrated.

- Retention maintenance is restored as explicit opt-in policy and scheduling. SessionEnd still performs no sweep. Preview does not authorize deletion; apply binds an exact selection manifest. Defaults are 30 days after session end and seven days in recoverable quarantine.
- Automatic cleanup requires a readable creation-time identity (macOS/Windows creation-time fields or Linux `statx`). Objects without reliable identity remain in place with `identity_unverifiable`; weak quarantine records from unpublished candidates remain protected. Change time and directory-layout summaries cannot replace this identity. Strong-identity quarantine, restore and incremental purge retain their normal lifecycle.
- Discovery has an explicit capacity boundary: a complete names-only scan must fit the invocation budget (20 seconds by default). Otherwise `capacity_exceeded` and incomplete status remain visible while registered work continues. No unconditional guarantee covers unregistered objects beyond that capacity.
- Marketplace identity moves from the 0.16.x experimental `codex-context-guard-v016` to stable `codex-context-guard`. Finish tasks dependent on the old runtime before switching their HOME, or use a separate HOME. Official operations may remove an old experimental cache; retained cache bytes do not prove loaded behavior or task continuity. No consumed cache is rewritten by this product.
- Source, native Windows/macOS, exact artifact, installation/upgrade, normal Hook trust, performance, CI/HOL and publication remain separate evidence. See [local acceptance](LOCAL_ACCEPTANCE.md) and the [stable identity contract](../tools/validation/STABLE_MARKETPLACE_IDENTITY.md).

## 0.16.1 — 2026-11-03

This section describes version 0.16.1. Public availability is determined
independently by [GitHub Release readback](https://github.com/GreenLv/codex-context-guard/releases).
The 0.16.0 storage and upgrade boundaries below remain in force, with these
changes:

- Fixed in this version: acceptance keywords inside a complete file path no
  longer create extra acceptance items or raise the activation score. Item
  text, prompt hashes and source spans keep the unchanged original line,
  and real obligations stated in prose (including the governed
  "run test_*.py" form) are still recognized.
- Session retention cleanup stays disabled exactly as in 0.16.0. The gap,
  its retained history and the restoration conditions are recorded in
  [Retention cleanup follow-up](RETENTION_CLEANUP_FOLLOWUP.md).
- Plugin listing metadata adds `interface.logo` (the bundled square SVG)
  and the Skill frontmatter license declaration;
  `interface.screenshots` stays omitted under the officially optional
  contract (see [Local acceptance](LOCAL_ACCEPTANCE.md)).

## 0.16.0 — 2026-11-01

This section records version 0.16.0. For current upgrade and state-copy
boundaries, see the 0.17.1 section above.

Compatible with schema-13 states written by 0.14–0.15.1; no migration. Schema
13, Stop protocol 5.0.0, the nine Hooks, and the default business-tool path
without execution approval are unchanged. Upgrade boundaries relative to
published 0.15.1:

- SessionEnd saves current state and, when active, recovery content. Session retention deletion is disabled: automatic sweeps do not run, and the `cleanup` command reports that it is unavailable with exit code 2 without deleting data. Existing v2 and legacy sessions remain on disk, so storage can grow; there is no automatic 30-day deletion or storage cap. This version provides no supported manual reclamation tool. Keep active tasks, session data, lifecycle locks and existing plugin caches intact. Direct calls to the retention deletion API also reject before accessing a path. Previously consumed caches retain their original behavior and are never overwritten.

- A known limitation carried over from 0.15.1 remains: acceptance keywords
  inside a file path can be counted as extra acceptance items. Multiple such
  items can activate Context Guard earlier than expected. A path name does
  not itself authorize an action.
- Exports create their target exclusively. Re-exporting to an existing path
  now fails with an actionable error instead of replacing the file; choose a
  new file name. Export paths reject symbolic links, and exports no longer
  tighten project directory permissions.
- Private-state writes fail closed when the permission boundary cannot be
  established or verified. On Windows this version sets and verifies a
  protected DACL on private directories through native APIs; that behavior is
  a source-level contract here, with native Windows acceptance recorded
  separately. Read-back compares the protected permission structure rather
  than raw SDDL text, so an otherwise identical DACL carrying Windows' AI
  metadata remains valid.
- Distribution text has explicit LF checkout rules, including extensionless
  files and TOML metadata; binary bytes are unchanged. Portable preflight
  rejects distribution byte drift before any installation.
- Session identities are validated. Missing or empty ids are refused; ids are
  injectively encoded instead of underscore-folded. Sessions whose ids contain
  only `[A-Za-z0-9._-]` (all UUID-shaped host ids) resolve exactly as before.
  A directory produced by the old underscore merging stays on disk but is no
  longer addressed by this runtime; continue such tasks under their original
  runtime.
- Direct CLI commands without an explicit data root now store state under the
  active `CODEX_HOME` (`<home>/context-guard`) instead of always
  `~/.codex/context-guard`; with `CODEX_HOME` unset the default is unchanged.
  Existing explicit data roots keep their meaning, and nothing is migrated,
  merged, or deleted.
- 0.17.0 switches the plugin marketplace identity to the stable
  `codex-context-guard`; the 0.16.x experimental `codex-context-guard-v016`
  remains a separate installed identity with its own cache. Registration and
  installation under the stable identity are official same-identity operations
  whose cache behavior (including possible removal of the old experimental
  cache) requires native acceptance for this exact candidate. Private state is
  not migrated by an identity change.
- Official Codex marketplace installation replaces the project installer.
  `codex-context-guard-v016` is an experimental identity; installation and
  strict second-operation no-op evidence must bind the exact artifact and host.
  Isolated portable old-cache checks cover synthetic fixtures only. The
  [later daily-adoption record](LOCAL_ACCEPTANCE.md#0160-daily-adoption--2026-11-02)
  verifies the published 0.16.0 artifact, normal nine-Hook trust and real
  old-cache preservation on both platforms. Old-task continuity, independent
  enable/disable behavior and GUI restart remain separate unverified gates.
  Existing interpreter.conf bindings are read and verified, but no automatic
  binding is created. POSIX discovery additionally probes fixed global Homebrew, Anaconda and
  Python.framework locations with isolated version/marker checks after PATH
  discovery fails; it does not search personal directories or create a binding.
  Windows retains PATH/launcher discovery and existing bindings, but loads its required system modules explicitly. Interpreter lookup does not auto-discover unloaded PowerShell modules; already loaded aliases/functions and existing path rules remain supported. The global auto-loading preference is restored after each lookup, including failure. Actual GUI restart acceptance remains pending. No archive repair or project installation rollback remains.
- Re-delivered or repeated UserPromptSubmit events stay independent: the
  hook payload carries no stable per-message identity, so nothing collapses
  and no input is dropped. A repeated (session, turn, prompt-bytes) shape is
  recorded only as a bounded, text-free diagnostic observation. Whether a
  real host re-delivers events, and whether a future host exposes a usable
  message identity, remain pending native facts.

## 0.15.1 — 2026-10-05

0.15.1 keeps the 0.15.0 storage and upgrade boundaries: new sessions
use `sessions-v2`, legacy `sessions` stay read-only, no migration runs, and
consumed caches are never refreshed. Finish old tasks before changing their
HOME’s selected plugin, or keep a separate HOME on the original runtime.
Schema 13, Stop protocol 5.0.0, all nine Hooks and the default business-tool
path without execution approval are unchanged.

An explicit resume releases a source-verified ordinary pause. A later user
event repeating the same pause text creates a new wait; replay of the same
event remains idempotent. A misclassified 0.15.0 pause recovers only during a
real later resume with its original source re-verified. Named inputs, exact
markers, choices and external dependencies retain their own conditions.

The CLI and PostToolUse share the documented `checkpoint-status` option
contract and reject abbreviations, duplicate bindings, missing values and
incompatible modes. The command inventory returned by `--commands` uses the
explicitly queried data root, independently of a missing or different Hook
environment. For `sessions-v2`, status queries validate the complete applicable
source set before and after projection, with bounded repeated checks, and
recheck the loaded file and current path. Obtaining a stable snapshot uses
bounded retries; exhausting them reports `state_changed_during_read`. Once
loaded, a changed state identity fails immediately with
`state_replaced_during_query`; disagreement between repeated source checks
reports `authority_sources_changed_during_query`. These query failures do not
restart the snapshot loader or return stale results. This source-set and
loaded-file identity contract applies to `sessions-v2`, not legacy inspection.
Status queries do not write private state or acquire the private lifecycle
write lock.

Windows concurrent diagnostic/state publication requires the Windows 10 RS1+
user-mode FileRenameInfoEx API and a filesystem supporting replace-existing
with POSIX semantics. Unsupported API/filesystem or permission denial fails
closed without fallback, target pre-deletion or in-place writes. Python 3.10+
and standard-library-only runtime requirements remain unchanged.

At `67bdb7ed0f19bedd70adce57c753b2d1d4ed6e91`, a new native macOS
`incident_host/v1` batch passed all ten gates with normally trusted Hooks on
CLI 0.160.0/Python 3.12.2. It observed runtime-tree SHA-256
`9149cfe72cde0750afa97c9a2aafad2a92edf969905026e029a8931c5da57fc1`;
this is a new actual batch, not relabeled evidence from `fc76650`.
The full Windows batch on the same source/runtime ran once and failed in
read-grant fixture preparation: five gates passed, five remain pending and
exact fixture restoration was independently verified. The original failing
grant's post-mutation descriptor and inner exception message were not retained.
Later fresh owned-object experiments do not reconstruct that missing telemetry.

The current tooling source is `66e90790c1ef972cd2cc8b084025f736ffe1b6a6`. Its complete local suite passed 2,389 tests across 102 modules, with zero failures or errors and 28 explicit platform/capability skips. The 43-file plugin runtime and original ACL helper are unchanged from the accepted native subjects.

The native Windows `distinct-source32` matrix at `329e5947cc5df0fbb865137aeb745e9e378359fa` passed all 32 cells with v3, v2 and `setup_s0` restoration verified. A subsequent complete `incident_host/v2-full` execution at the same source passed all ten gates through strict offline mapping at `66e9079`. The signed ordinary-tool request was recovered from its exact original persisted bytes; only the collector's extra restoration-diagnostics field differed. Request digests, actor/tool bindings, raw permission readback, restoration and nested Stop checks stayed strict. This retains the original native execution identity and does not claim a new collector execution on `66e9079`. Earlier failed runs remain failed on their original subjects.

Canonical history source checks cover 86 raw records, 61 active cases and 230 unique nodes: 169 fresh passes and 61 unchanged-input reuses. All 60 eligible source cases passed; this includes 17 DSH shared-semantics analogues and excludes one approved incomplete case. The two current incidents have accepted macOS and Windows evidence. Other historical native gaps remain visible and do not imply extra native model batches under the frozen release plan. Final reader acceptance, exact-final-commit full CI/HOL and publication remain coordinator gates. The HOL report companion binds checkout/report identities; it does not establish registry ingestion, publisher certification or a public Trust score.
See the [acceptance record](LOCAL_ACCEPTANCE.md) for original subjects and
counts. The earlier setup/readiness failure and historical 0.15.0 CLI 0.158.0
evidence retain their own subjects. Changed candidate runtime bytes need a
fresh isolated installation; no consumed cache is repaired from new bytes.

## 0.15.0 — 2026-10-02

New sessions use `sessions-v2`; existing `sessions` trees stay with their
original runtime and are read-only to the new runtime. No migration or legacy
cleanup is supported. A recorded SessionEnd does not prevent later writes.
Do not resume an old task through the new runtime expecting automatic import.
Keep its original cache and session data; confirm the actual loaded Hook
path and source identity before continuing under the original runtime.
Cache preservation alone is disk evidence, not a host continuation proof.
Ordinary tools retain their approval-free path; unverifiable adopted release
state and completion cannot be certified. Read surfaces can inspect both
namespaces. Lifecycle locks live outside deletable v2 session subtrees.
Fresh isolated installation and bounded live Stop/compaction/recovery passed
on macOS and Windows for the current runtime. Windows kernel-lock tests passed
through both direct Python and venv launchers. macOS observed the original
runtime continuing after candidate activation. Windows passed explicit old
runtime continuation in one HOME while new tasks used another HOME. An in-place
upgrade was observed selecting the new Hook for an existing task on its next
turn, even with the original process alive. Finish old tasks before changing
their HOME’s plugin selection, or use the separate-HOME route. A rename failure
in an older isolated HOME remains an unrepaired diagnostic; the fresh
environment acceptance does not claim that original path was repaired.
Model, source, installed and publication evidence remain separately bounded.
See [session storage and upgrades](SESSION_STORAGE.md).


The `commentary_chain/v1` and `commentary_control_chain/v1` native-acceptance
profiles are separate from portable runtime checks and the existing six-gate
`host_behavior` profile. Their scoped results reuse installed 0.14.2 runtime
bytes; neither profile changes the Hook or state-schema compatibility contract.

## Python CI coverage

The runtime minimum remains Python 3.10. [CI policy](CI_POLICY.md) separates
routine coverage from the full release screen through Python 3.14; it does not
change the interpreter requirement or certify untested future versions. CI
runner results remain distinct from native Codex host acceptance. Historical
results below retain the versions and platforms actually exercised.

## 0.14.3 — 2026-09-29

Compatible with schema-13 states written by 0.12–0.14.2; no migration. The
Stop decision surface is unchanged for identical inputs (verified by a
normalized old-vs-new full-process differential on neutral, claim, wait and
compact/resume scenarios). New observable outcome:
`consumed_source_changed_before_commit` when a consumed prompt record changes
between read time and commit. Native Windows Hook-process checks passed;
both macOS and Windows passed the bounded `stop_host/v1` profile on CLI
0.158.0: official trusted Hook observations, successful Stops, a waiting-condition
correction, actual compaction and cold continuation with pending work retained.
Older CLI versions are not retested. This profile does not certify all six
`host_behavior` gates or reproduce the original incident state. See
[local acceptance](LOCAL_ACCEPTANCE.md) for exact boundaries.

## 0.14.2 — 2026-09-25

The 0.14.2 release line separates action speech from object data and distinguishes
observed predicates from whole closure in feedback. Standard/strict still
introduce no ordinary-tool execution approvals. The historical 0.14.1 native
results do not validate these changed bytes. On the current runtime digest
`2bd5abc8baa71abddd9e80e3194eb6aac8fc10f6ad1bba97b0742208aa07830f`,
macOS and Windows each passed separate scoped complete-answer, partial-answer,
and exact-marker control replays against bounded native runs. The original collectors
retain their `native_acceptance=not_established` results; later zero-model
profiles do not rewrite them. Neither partial run executed the suite, and
both final product SessionStart runs lacked a completed notification before
cleanup. Both exact-marker
controls left future observation pending. The original Windows compaction and
Stop chains plus Archive-045 remain unresolved. The user allowed this release
scope without adjudicating those cases; they are not verified fixes or passes.
These scoped results do not establish whole-task closure or actual
compaction-threshold calibration. Final publication identity remains separate. See
[development status](https://github.com/GreenLv/codex-context-guard/blob/e25be98037b2e1a9b3953faf6f3a1d45699407f6/docs/DEVELOPMENT_0.14.2.md) and the
[acceptance record](LOCAL_ACCEPTANCE.md).

The 0.14.2 commentary and derived-sidecar readers compare `lstat` before/after
and `fstat` before/after separately, retaining `ctime_ns` in each stability check.
Cross-API binding compares device, inode, size, modification time, mode and link
count. CPython 3.12.10 Windows [path stat](https://github.com/python/cpython/blob/v3.12.10/Modules/posixmodule.c#L2139)
copies birth time into ctime, whereas its [handle stat](https://github.com/python/cpython/blob/v3.12.10/Python/fileutils.c#L1233)
uses the attribute conversion's change-time field. Those ctime values are not a
cross-API equality contract. Persisted identities continue to use handle fields;
freshness uses the same provider. Full content and prior-prefix digests remain
required. Synthetic provider-mismatch regressions do not establish native Windows
acceptance for the repaired candidate; new runtime bytes invalidate old installed
and native artifact evidence.

## 0.14.1 metadata patch

This patch adds a marketplace link to the existing license and updates product
version identifiers. Hook behavior, Python support, schema 13 and Stop 5.0.0
are unchanged. Existing 0.14.0 users do not need this metadata update for
runtime correctness. The new manifest still creates a distinct immutable
cache; never overwrite 0.14.0 caches. See the [acceptance record](LOCAL_ACCEPTANCE.md)
for exact evidence; HOL scores and publication remain separate.


Compatibility statements are evidence-bounded. Passing unit tests on one
platform does not prove a fresh installed runtime on another platform.

At the recorded 0.14.0 release-line source boundary, public availability was still subject to tag and Release readback. Commit `1217029d1d6f3a640e11cdbab7a39b6f1a028a9d` uses schema 13 and Stop 5.0.0 and passed the source matrix, all 16 candidate CI jobs, HOL scanning and a five-gate macOS portable run. That result does not establish the six-gate native Host path, native Windows, fixed-model behavior, daily installation, tag or Release for this runtime. Source and runtime changes require their own exact-subject checks.

Local
synthetic Hook tests include lexical Windows drive-path binding and unsupported
UNC/device-path controls; they are not Windows-native Hook acceptance. The
CLI 0.153.4 Host-wire adapter can read an already-present, same-call terminal
item from its bounded session transcript when PostToolUse carries only text.
It recognizes supported single-file FileChange, focused pytest and exact cat
results; arbitrary command output is not an execution receipt. The repair's
current source checks alone do not establish a new installed or native Host result. The
Windows PowerShell path additionally accepts one exact literal-path
`[System.Console]::Write([System.IO.File]::ReadAllText(...))` file readback only when the verified
Host stdout equals the stable current file bytes. PowerShell `cat` output is
not normalized into success; BOM and physical-path uncertainty remain unknown.
The Windows shell primitive has an independent byte probe, not a candidate
native Hook pass. The shared core v2 files are maintained here; each downstream mirror and consumer
pin needs an independent exact-commit and file-SHA-256 check. No additional daily-host, full native-platform or release status is inferred from these source checks. The candidate can reject an
attempt to adopt host Goal-complete interception with `capability_unavailable`:
its current Hook matcher does not cover a verified synchronous `update_goal`
route. Guard-owned proof and whole-completion checks remain active; native
Goal interception requires a separate host capture and readback.

Version 0.12.4 also includes CG122-08: subordinate or local completion
reports no longer enter root completion proof selection. Its source regressions
are distinct from coordinator acceptance and actual-host validation; P3 reader
review and P4 candidate gates must include this behavior.

## Baselines

### 0.14.0 release-line source (public identity separate)

- Private state schema: `13`; schema migration details are in [versioning](VERSIONING.md).
- Stop protocol: `5.0.0`
- Proof protocol: `1.0.0`
- Work-unit protocol: `3.0.0` (stored records remain `work-unit/v1`)
- Execution protocol: `3.0.0`
- Diagnostic classifier: `3.3.0` (position-aware PreToolUse)
- Python: `3.10+`; Hook runtime dependencies: Python standard library only

### Historical published 0.13.9 baseline

- Release date: 2026-09-14; scope: answer delivery, bounded continuation feedback, Windows SessionEnd entry and HOL maintenance.
- Private state schema: `12`; schemas 11, 10 and 9 migrated, while schemas 7 and 8 remained read-only.
- Stop protocol: `4.0.0`; proof `1.0.0`, work-unit and execution `3.0.0`, classifier `3.3.0`.
- The recorded 0.13.3 portable run used Codex CLI `0.153.4` on macOS and `0.149.0` on native Windows; Windows CI used `0.150.1`. Those are historical test subjects, not automatic 0.14.0 compatibility claims.

The currently published version is determined by the verified [GitHub Releases listing](https://github.com/GreenLv/codex-context-guard/releases).

Earlier releases retain their own tested Codex versions. Hook schemas and plugin installation
behavior may change in future Codex releases and must be revalidated.

## 0.13.3 release scope

Version 0.13.3 keeps the 0.13.2 schema, protocols, activation rules and host
permission boundary. It checks whether an action belongs to release enforcement
before reading or validating private release state. Ordinary commits and single
branch pushes therefore remain available when an active release ledger is
unreadable; tags, package uploads, GitHub Releases, mutation runners and
restricted compound calls retain fail-closed release checks. Exact commit
`7e5212e` passed Candidate CI and HOL plus independent portable acceptance on
macOS and Windows. The 0.13.2 real-host evidence remains under its original
version identity and is not relabeled as 0.13.3 evidence.

## 0.13.9 release scope

The root pause classifier requires complete English dependency tokens, with
bounded ordinary inflections. Embedded fragments in words such as `explicit`
or `preview` no longer create external waits. Chinese dependency phrases and
adjacent `CI` retain their meaning. Existing persisted wait types are unchanged;
use a fresh test session to validate the corrected classification.
The native continuity draft now emits the supported `Continue.` resume signal.
No default execution approval, schema or external-fact requirement changes.
Earlier 0.13.8 results retain their original identities and do not establish
native acceptance of this new runtime. The accepted 0.13.9 runtime now has independent Windows and macOS six-gate host results and portable results; see [exact execution and replay identities](LOCAL_ACCEPTANCE.md#0139-native-acceptance-closeout-2026-09-14).

## 0.13.8 source-candidate scope

Version 0.13.8 closes reply-only explanation requests on delivered answers while
retaining mixed execution and validation requirements. The entire request must match a bounded English/Chinese information grammar. Unknown trailing instructions and unsupported topic wording stay pending, including some complex pure consultations. How-to questions can name operations without requesting execution. A direct request to resume execution draws at most
one Stop correction when the reply itself still identifies authorized assistant
work; user-only input and external waits remain available. This is completion
feedback, not a new tool-authorization gate. Schema, protocols, activation,
default tool access and release enforcement are unchanged. Codex CLI 0.153.4
clamps SessionEnd to three seconds. The consumed 0.13.7 candidate requested
ten seconds, but the host still allowed only three; it also reached a broken
WindowsApps Python alias after `py -3.12` exited 112. Version 0.13.8 declares
three seconds, tries the verified generic Python earlier, treats launcher
probe errors as negative probes, and routes SessionEnd directly to the heavy
core on both platforms. An opt-in private Windows trace distinguishes entry,
product return and interruption without recording input. Copied-state replay
does not establish fresh trusted-host completion.

Historical delivery reconstruction is unchanged and does not repair already-open
items from earlier tasks. The new tests use isolated synthetic Hook payloads;
they do not establish the current desktop's native compaction behavior or a
fresh trusted installation. Changed runtime bytes invalidate earlier artifact
and installation evidence. See [local acceptance](LOCAL_ACCEPTANCE.md).

## 0.13.4 historical source-candidate scope

The consumed, unpublished 0.13.4 candidate updated repository-maintenance tooling only: the pinned HOL
scanner action, its locked validation closure, and an explicit manual
registry-refresh route. It keeps the schema, protocols, activation rules and
Hook decision behavior of the published 0.13.3 runtime.

On this Windows host, repository validation, public-tree audit, phase-transition
audit, Ruff, compilation, nine-Hook self-test, the locked 58-package closure,
and isolated install/no-op/parity/lifecycle checks pass for the source
candidate. Its 1,079-test current-behavior run has 1,061 passes, 15
capability skips, and three failures because this host's `Restricted`
PowerShell policy prevents the test harness from loading `.ps1` Hook commands.
Those failures are a native-host limitation, not a passing Windows acceptance.
Candidate CI, HOL, registry ingestion, public readback, tag, and GitHub Release
remain pending and are not implied by these local results.

## 0.13.2 baseline scope

Version 0.13.2 changes the published baseline from 0.12.4. Its default-path behavior change is a contract change, not a
bugfix: the `standard` and `strict` profiles no longer execute
natural-language authorization gates for ordinary edits, commits, pushes,
tags, or publications, and the edit-provenance chain
(`observe_source_pre`/`observe_source_post`, `prepared_source`,
`expected_commits`, authorization generations) is removed from the default
path together with its helper code. Deciding whether an action is within the
user's authorization belongs to the main executing agent, guided by the real
conversation, repository rules, and host permissions; a Context Guard allow
was never authorization. `strict` documents enforced proof obligations only
and never implies Git or release gating. The `release` profile is unchanged
when explicitly adopted or explicitly declared (`context-guard release`):
tier-A identity actions still require exact one-shot `action-ticket/v1`
tickets. `observe` records bounded would-results and never blocks.

Migration guarantees: schema 12 is written only forward. Schemas 11, 10, and
9 migrate (schema 10 chained through the schema-11 wait-condition rewrite)
with durable records preserved and no lossy rewrite path; schemas 7 and 8
remain read-only. Old natural-language authorization records are preserved
as `participation: "historical"` history and never block anything. Old
pending questions without trusted delivery facts are annotated "historical
answer-delivery uncertain" instead of being mechanically re-asked. Consumed
versioned caches stay immutable and are never refreshed from new source
bytes.

The mode profile values are unchanged on the wire (`standard`, `strict`,
`release`, `observe`, `off`/inactive); what changes is what the default
profiles enforce. Protocol identities are: schema 12, Stop protocol
4.0.0, Execution protocol 3.0.0, Work-unit protocol 3.0.0, Proof protocol
1.0.0, classifier 3.3.0, and the new `response-delivery/v1` dimension. The 0.13.2 source suite passes on macOS: 1,076 tests, 0 failures, 0 errors
and 11 capability skips. Exact-commit macOS portable installation, strict
no-op, runtime parity and installed smoke pass at `9039fa7`. macOS and Windows native results have been reviewed, including Windows portable validation. Windows review covers saved result files and their links, not a fresh raw-capture replay; [local acceptance](LOCAL_ACCEPTANCE.md) records the exact boundaries.
The 0.13.1 source and macOS portable results retain that version and commit;
they do not establish acceptance for changed runtime bytes. Final-commit CI, HOL and publication identities are recorded in the separate release receipt.

## 0.12.4 release scope

Version 0.12.4 uses schema 11 for source- and subject-bound waiting conditions. Follow-ups retain unfinished work, while valid independent switches isolate the prior business task and preserve explicit session restrictions. Recovery pages require a session ID and return full prompt text or the exact persistent-constraint span, plus bounded continuations for large verification metadata. Default recovery, diagnostics and completion share the applicable scope.

Supersession parsing distinguishes an actual correction of a requirement-like target from an operational noun phrase. In particular, a permission-boundary correction retry that keeps the existing authorization unchanged does not raise an ambiguous-target clarification merely because its Chinese text contains `修正`; `修正 R001` and equivalent corrections that name a requirement-like object remain authoritative, and unresolved genuine corrections still fail closed. A normally trusted 0.12.3 macOS trial exposed this false clarification with exact prompt bytes after activation, unauthorized-push denial, and the bounded edit had already succeeded. The consumed 0.12.3 cache remains immutable; its partial and failure evidence is not a 0.12.4 pass.

A root push re-authorization that names the current candidate commit is a binding to that existing Git object, not an instruction to create another commit. An explicit 40-character SHA is retained in the authorization target; it must match the live repository HEAD and exact push target. Stale SHAs, another repository or ref, absent readback, replayed or consumed authorization, and ambiguous target state remain fail-closed. Earlier native trials consumed the unreleased 0.12.2 and 0.12.3 runtime bytes; 0.12.4 has a new runtime identity. Its independently passed macOS and Windows portable results and the accepted macOS and Windows real-host composites are recorded separately in the [acceptance record](LOCAL_ACCEPTANCE.md). Their original sessions and execution-evidence limits remain distinct.

External factual closure currently covers a uniquely bound registered subagent lifecycle ending through `SubagentStop`. A stopped child may have failed: its parent requirements remain pending. An unrelated tool success, ordinary user confirmation, missing start event or ambiguous child identity cannot establish that external fact. CI, review approval and other producers without a supported binding remain waiting.

Schema 10 derives one unresolved condition per old waiting unit; external waits remain external. Schema 9 migration and schemas 7/8 read-only compatibility remain unchanged. Early schema-11 state with the exact four-field source-observation context is also a read-compatible input: after content-hash and field validation, resume adds an empty bounded decision list and preserves the existing observations. Malformed predecessor records remain integrity failures. All nine Hook events, public protocols and Python 3.10+ remain unchanged. P1, CG122-08 and P2 have bounded source acceptance. The recorded runtime has passed portable acceptance independently on macOS and Windows; macOS and Windows also independently pass all six real-host behavior gates through reviewed composites of two original sessions on each platform. The reviewed tools/documentation successor has passed its separate source suite and a new evidence-text reconciliation and exact-byte reader review; prior source runs and document reviews retain their original identities. The source successor at `90159961678e854edf263b640b40b26e13359219` separately passed Candidate CI, HOL and macOS full-source install parity. Release metadata retains the same runtime tree; exact release-commit and publication checks are separate from those earlier results. The raw mappings currently verify the observed Bash command-Hook shape; they are not evidence for unobserved tool shapes or authorization canaries. Offline archive-view replay preserves each child’s original evidence and restores the starting capture directory before acceptance; all writers must be stopped first. Platform/version compatibility does not establish identical executable bytes across sessions. No source test or synthetic Hook replay substitutes for a native gate.

## 0.12.1 release scope

Version 0.12.1 changes packaged Skill instructions and source validation tooling.
The existing runtime already binds a clear push request to a unique task/repository
target; the Skill now follows that behavior without requiring a second confirmation.
Hook implementation, schema, protocol versions, and the nine-event wire are unchanged.

The new packaged bytes require exact 0.12.1 install/no-op/parity and lifecycle
checks on macOS and Windows. Unchanged real-task, Hook-trust and hot-path behavior
retain the original 0.12.0 evidence; this does not relabel old runtime-tree digests.
The [acceptance record](LOCAL_ACCEPTANCE.md) keeps those scopes separate.

## 0.11.1 candidate status

Version 0.11.1 is an independent unreleased maintenance line: managed
marketplace staging migration from the exact historical fixed-name directory
(only when its manifest still binds to this repository), in-process session
locking, B-tier target parsing corrections, and the release authorization
bridge that accepts the current `release-readiness/v3` producer output and the
explicit legacy `v2` value while every unknown readiness schema fails closed.
Its release-doc, source, and native gates are separate from 0.12.0.

## 0.12.0 release status

Version 0.12.0 is the preceding behavior/protocol release, built on
top of the `0.11.1` maintenance content. The behavior work adds:

- Schema 10 with the explicit work-unit lifecycle (`active`, `completed`,
  `awaiting_user`, `awaiting_external`, `deferred`,
  `historical_unresolved`). Old active parent chains are isolated as
  `historical_unresolved` instead of silently passing or failing; Stop
  protocol 3.0.0 handles ordinary endings automatically, allows at most one
  visible Stop interruption per turn, and keeps default feedback anonymous
  and bounded to the current work unit.
- Enforcement profiles: `standard` checks only current root-user semantic
  authorization for real high-risk actions; `strict` adds enforced proofs;
  `release` additionally consults candidate-closure, publication-readiness,
  and one-shot `action-ticket/v1` facts behind an explicit adoption through
  the versioned release adapter; `observe` records the identical decision
  without blocking; `off` and inactive sessions gate nothing, so corrupt
  private state cannot deny ordinary tools.
- A position-aware command classifier with real executable positions,
  subcommands, and effects; echo, search, quoted, and `--dry-run` forms are
  never actions.
- Hook visibility: every allow path returns the plain empty object, the nine
  Hook definitions carry no persistent `statusMessage`, and the private
  staging and proof receipts no longer enter the visible event stream.
  Denials, integrity failures, and Stop corrections remain visible. Under the
  official Codex matcher contract, the `PreToolUse` matcher is shrunk to the
  gated tool surfaces (Bash, apply_patch with its Edit/Write aliases, all
  `mcp__` names, and bare mutation-method names) while `PostToolUse` keeps
  the match-everything wire for evidence collection.
- A model/agent-agnostic protocol layer (`cg_protocol`) separated from the
  Codex Hook adapter (`cg_codex_adapter`); the heavy core still consumes the
  Codex wire directly for compatibility.

The public Hook event set (nine events), the Python floor, and the
standard-library-only dependency boundary are unchanged. macOS Phase-6
verification of the current source passed in isolated disposable Codex homes:
installation, strict no-op, byte parity, the installed lifecycle smoke, a real
no-bypass fresh task, resume-after-upgrade from a real 0.11.x schema-9 session
(in-place schema-10 migration with the old immutable cache preserved), a
48-session observe shadow, and a canary over ordinary, unauthorized,
under-specified, and explicitly authorized mutations plus a resumed task.
The Phase-6 Windows R11 lane independently passed all seven native gate groups
for the prepared source and its 26-file runtime tree (SHA-256
`fa5928a3ce754120b4f7a5ce4d9907d04a80cc948780f72ffdfe96187924f4ae`),
including the 684-test suite, isolated installation/parity/lifecycle checks,
fresh and schema-9-resume checks, observe/shadow thresholds, authorization
canary, and nested wrapper regressions. Cleanup left no retained task IDs. This
is explicitly authorized remote-reported provenance, not a claim that macOS
executed the Windows report. Implementation commit
`8e49604f57ebdb4d9cee6ea14208b56d3f4e27d3` subsequently passed the macOS
portable native profile on the same runtime-tree digest: exact clean source
identity, isolated install/no-op/parity/lifecycle, and cleanup all passed.
Documentation-only successors preserve both native runtime results, but each
successor requires its own exact-main automation and publication checks before
it can become a new release identity. The 0.12.0 release identity and public
readback remain separate evidence recorded in the [local acceptance record](LOCAL_ACCEPTANCE.md);
normal user-runtime installation and downstream consumer adoption are not
established by this document.

## 0.11.0 release status

Version 0.11.0 adds the synchronous `PreToolUse` event, exact
`action-ticket/v1` enforcement for A-tier publication identity mutations,
root-user target matching for B-tier remote mutations, and append-only
`work-unit/v1` state. Stop 2.1.0 validates declared waits and deferrals against
observed ownership, authorization, and dependency facts. Quoted, attributed,
code, and reply-annotation text is excluded before supersession attribution.

Runtime baseline `ea73bed7a387295e1f6475e743e623298413e710`
passed the complete source suite, isolated installation/no-op, 68-file parity,
the nine-Hook self-test, lifecycle smoke, action-ticket cases, and fresh-task
Hook acceptance independently on macOS and Windows. The Windows result has
explicitly authorized remote-reported provenance rather than a locally signed
machine annex. Hook enforcement is a strong guardrail, not a complete security
boundary: platform approval remains in force and specialized tools that do not
participate in Codex Hooks remain an explicit coverage gap.

## 0.10.0 release status

Version 0.10.0 advances private state to schema 8 and the diagnostic classifier to 2.4.0. It derives the required operation, subject, and requested surface from non-negated clauses; evidence for a different operation or adapter manifest cannot close the item. Schema 7 remains a read-only compatible input and upgrades deterministically.

Implementation baseline `e4fccf690bcbc2be79d0b8d42a1a269f87072120` and documentation candidate `8178569634190df37ed0c342f8604e63e283082f` share the same 19-file runtime tree, with SHA-256 `aee9a33d40855ddf5efdbd1fec7f327945a273f15eb5f64ff53fefed2a40f6b7`. Candidate `8178569` passed the complete local source matrix and main CI run `33592448790` across 12 Ubuntu, macOS, and Windows Python jobs. macOS passed isolated and managed installation, strict no-op, four-way byte parity, installed lifecycle smoke, and a fresh trusted-Hook task. Windows independently passed source, isolated install/no-op/parity, self-test, and lifecycle smoke for the implementation baseline. Context Guard has no separate package artifact; the source tag is its release identity. DSH Completion Guard has its own artifact and native-platform evidence, which does not substitute for a Codex gate.

## 0.9.5 release status

Version 0.9.5 keeps schema 7, Stop protocol 2.0.0, Proof and Execution protocol
1.0.0, classifier 2.3.2, Python 3.10+, and the eight-Hook wire. It automatically
derives ordinary non-visual proof records from successful reads when a
checkpoint is staged, narrows UI-wording classification, and binds task, file,
and Windows-path evidence to the exact item that was read. Images, UI results,
and scopes that cannot be checked exactly still require explicit proof.

Native macOS and Windows independently pass source, installation, strict
repeat/no-op, product-parity, installed lifecycle, and fresh trusted-Hook
gates for the 0.9.5 product bytes. Documentation-only release commit
`e0aed2d7bdbd88643ae2559dc8cd655aa369e049` passes the 12-job main and tag CI
matrices; the same commit passes the main-branch HOL scan. Annotated tag
`v0.9.5` resolves to that commit, and its bilingual, non-prerelease GitHub
Release was the published baseline for that acceptance. Downstream consumer updates remain a
separate adoption surface.

## 0.9.4 release status

Version 0.9.4 carries forward the Stop protocol introduced by the consumed,
unpublished 0.9.0 through 0.9.3 candidates and fixes the Hook payload
transport. Under Stop protocol 2.0.0, an authenticated full-coverage
checkpoint is the sole authority for completion. Classifier 2.3.2 remains
diagnostic-only; privacy, integrity, invalid control, and explicit
user-persistence failures remain hard gates. Schema 7, Proof protocol 1.0.0,
Execution protocol 1.0.0, Python 3.10+, and the eight-Hook wire are unchanged.

The `Stop` and `UserPromptSubmit` hook entrypoint now reads raw stdin bytes and
decodes them as UTF-8 explicitly instead of accepting the host locale codec.
On Windows hosts whose ANSI code page is a legacy multibyte code page, the
previous behavior corrupted every non-ASCII payload byte before journaling:
requirements and completion wording were stored mojibake-prefixed, the
classifier could not observe completion-claim text, and payload bytes that were
invalid in that codec crashed the hook process instead of producing a visible
result. The corrected transport journals payload text byte-exactly and rejects
bytes that are not valid UTF-8 with a visible one-line message while exiting
cleanly, matching the established invalid-JSON contract. Subprocess
regressions cover byte-exact Chinese journaling, the full UTF-8 Stop decision
contract, and invalid-byte rejection. Hosts that already deliver UTF-8 pipes
are unaffected except for the added invalid-byte visibility.

The public incident manifest contains eight reviewed fixtures across eight
root-cause families. The immutable 0.8.12 runtime reproduces two target false
continuations, while the current 0.9 source produces zero. Source, installed,
native macOS, and native Windows evidence is recorded independently in the
[development plan](DEVELOPMENT_PLAN_0.9.md) and acceptance record. PR,
exact-main CI/HOL, annotated-tag CI, the bilingual GitHub Release, and public
readback pass as separate gates.

The private incident-corpus tool uses exact `0700`/`0600` modes on POSIX and a
protected, dual-read-back-verified DACL on Windows. It calls
`SetNamedSecurityInfoW` with only DACL and protected-DACL flags, null owner,
group, and SACL pointers, and access entries for the current user, `SYSTEM`, and
the built-in Administrators group. Verification uses both the supported
`GetAccessRules` API and `RawSecurityDescriptor`; each path requires exactly
those three unique Allow FullControl ACEs, the correct directory/file
inheritance flags, and protected-DACL state. A missing PowerShell host or a DACL
that cannot be written and verified is a fail-closed corpus-tool failure; it does
not weaken the independent public-fixture benchmark or Hook runtime privacy
gates.

The 0.9.0 candidate passed native macOS acceptance before the POSIX-mode gap was
found during native Windows source testing. The 0.9.1 candidate introduced a
protected ACL, passed macOS acceptance, and then failed closed on native Windows
because `Set-Acl` requested `SeSecurityPrivilege` from a standard user token.
Both candidates were installed and consumed, so their caches are immutable.
Version 0.9.2 advanced the package identity and wrote only the DACL rather than
repairing either candidate in place. Native Windows then confirmed that the
write succeeded and both supported readback paths contained the exact three
ACEs, while the PowerShell `.Access` adapter did not reliably enumerate the
collection. Version 0.9.3 changed the verification path and package identity
without rewriting any consumed cache, passed the Windows source gates, and was
installed; its first native fresh-Hook run then exposed the stdin transport
defect corrected by 0.9.4, which advances the package identity without
rewriting any consumed cache.

Exact 0.9.1 candidate `02e7f57` passes the complete macOS source suite with 225
tests and five capability-aware skips, isolated and default-home installation,
strict second no-op, source/staging/live/archive parity, installed self-test and
lifecycle smoke, restoration of archived 0.8.12 and 0.9.0 live trees, and a
fresh trusted Stop replay with zero continuations. Native Windows must rerun
the ACL-focused and complete source suites before installation; this macOS
evidence does not substitute for that gate. Native Windows 0.9.1 passes three
of five focused incident-corpus tests and then stops at the `Set-Acl`
`SeSecurityPrivilege` failure; benchmark report absence is downstream of that
failure. The consumed 0.9.2 DACL-only correction exposed the readback-
enumeration defect on native Windows.
On macOS, exact 0.9.2 source, isolated/default installation, strict no-op,
four-way parity, installed smoke/recovery, and fresh trusted-Hook evidence pass;
historical 0.8.12, 0.9.0, and 0.9.1 live trees were restored from immutable
archives after host cleanup without changing their content digests. This does
not substitute for native Windows execution of the corrected verification
contract. Native Windows on exact `56cb70a` passes the complete source gate
(233 tests with six capability-aware skips, ten focused incident-corpus tests
including a pinned Windows PowerShell 5.1 ACL regression), the benchmark with
8/8 authority outcomes and the unchanged fixture manifest hash, isolated and
default-home installation with strict second no-op and staging/live/archive
parity, installed self-test and lifecycle smoke, and a fresh no-bypass
non-interactive task whose persisted state records the full Stop decision
contract with byte-exact Chinese journaling. Native macOS independently passes
the repository and privacy gates, ten focused incident tests with four
Windows-only skips, the benchmark at 8/8 with zero false continuations and
diagnostic accuracy 1.0, 233 tests with nine capability-aware skips, the
eight-Hook self-test, Ruff, external-cache compilation, and diff checks. Fresh
isolated and default homes pass installation, strict no-op and read-only
audits, 46-file source/staging/live/archive parity, installed self-test, and
lifecycle smoke; all 16 indexed default-home live/archive pairs remain equal.
Fresh no-bypass tasks exercise UserPromptSubmit, PostToolUse, Stop, and
SessionEnd from installed 0.9.4 with byte-exact Chinese journaling, zero Unicode
repairs, the authoritative `protocol_default/allow_neutral` outcome, one
preserved pending requirement, and zero continuations. PR, exact-main CI/HOL,
annotated-tag CI, the bilingual Release, and public readback pass independently.

## 0.8.12 release status

Version 0.8.12 advances only the completion classifier and package identity.
Classifier 2.3.2 treats a completion phrase inside a bounded quotation followed
by a Chinese category label such as `类声明` or `这种表述` as meta-discussion,
while standalone quoted assertions and explicit first-person confirmations
remain whole-task completion claims. Schema 7, the Proof, Stop, and Execution
protocols, Python baseline, and eight-Hook wire are unchanged.

Focused source regressions replay the reported Stop decision and retain direct
completion controls. Repository and privacy validation, 219 tests with five
capability-aware skips, the eight-Hook self-test, Ruff, external-cache
compilation, and diff checks pass on macOS. Exact candidate
`c66ac824f0d9d2015f1725417a2e50f5a96f31da` passes managed installation,
strict repeat/no-op readback, installed self-test, lifecycle smoke, and fresh
trusted eight-Hook tasks on native macOS and Windows. Both native tasks persist
clean schema-7 state and `SessionEnd` recovery after normal exit. CI, HOL, the
annotated tag, GitHub Release, public readback, and downstream consumer pinning
remain independently verified evidence surfaces.

## 0.8.11 release status

Version 0.8.11 folds in the consumed 0.8.9 and 0.8.10 candidates (schema 7,
classifier 2.3.1, Proof/Stop/Execution protocols) and changes only Hook
command resolution plus installer diagnosis. The consumed 0.8.10 candidate
introduced the fallback; 0.8.11 tightens its version gate to the documented
strict-semver contract: both command forms accept only a lone `X.Y.Z`-shaped
directory (exactly three dot-separated numeric components, no leading zeros)
as a surviving candidate, and a lone `0.0.0` tree is still a valid first
candidate on both platforms.

An observed macOS Codex CLI 0.149.0 default home pruned every historical
versioned live cache when a fresh task started on 2026-08-26, keeping only the
installed 0.8.9 tree. The hash-indexed archive stayed intact, but an open task
that still referenced its pruned `$PLUGIN_ROOT` path lost later Hook
invocations until a safe-installer apply restored the exact bytes. Managed-apply
preservation therefore does not extend to host task-startup cleanup. Native
Windows acceptance on Windows 10.0.26200.9168 did not reproduce the pruning
during its fresh task, so cleanup remains an observed macOS host behavior, not
a universal cross-platform claim.

Both Hook command forms now prefer the pinned plugin root and otherwise resolve
the newest surviving strictly semver-named (exactly three dot-separated numeric
components, no leading zeros), non-symlink Context Guard tree
under the managed marketplace cache root (`CODEX_HOME` when set, otherwise
`~/.codex`), failing closed with an actionable reinstall hint when nothing
survives. Windows hosts execute `commandWindows` through a shell with
PowerShell semantics that expands `$env:` references, as the accepted 0.8.8
`-File` form proved; the payload is therefore the readable PowerShell resolver
itself, with no nested invocation or transport quoting that an outer layer
could strip. The
fallback executes only trees materialized by the host from the
sanitized marketplace source; it may run a newer runtime than the one a
rescued task originally trusted, it does not verify per-file hashes at spawn
time, and it never mutates consumed caches. The hash-indexed archive remains
the only authority for restoring exact historical trees. Read-only installer
runs now name host startup pruning and the `--apply` restore action directly.

Exact candidate `d7c9b0b5769c110c743f2a20a487ac40078d7713` has independent
native acceptance on macOS and Windows with Codex CLI 0.149.0 and Python 3.12.
Both platforms passed default-home managed installation, strict second no-op,
read-only audit, 15-product-file source/staging/live/archive parity, installed
eight-Hook self-test, lifecycle smoke, and fresh interactive trust without a
bypass. The Windows run additionally executed the native PowerShell resolver
gate and preserved its historical live-cache set across fresh task startup;
the macOS run observed pruning and verified manager restoration from the
trusted archive. CI, main/tag state, GitHub Release publication, and downstream
consumer pins remain separate evidence surfaces.

## 0.8.8 release status

Version 0.8.8 changes Hook interpreter selection without changing the eight
events, payloads, schema, protocols, classifier, or private-state behavior.
The POSIX launcher probes versioned Python 3 commands before generic names;
the Windows launcher validates generic commands first, then versioned commands
and `py -3.x` fallbacks.
Both require Python 3.10+ and preserve Hook stdin/stdout/stderr.

Native macOS 0.8.7 deterministic install and lifecycle gates passed, but a
newly trusted interactive Codex CLI 0.149.0 task exposed that bare `python3`
resolved to `/usr/bin/python3` 3.9.6 even though Python 3.12.2 was available
later on `PATH`. `UserPromptSubmit` and `Stop` exited with code 2; direct
reproduction reached the runtime's Python 3.10+ guard. That fresh trusted-Hook
gate therefore failed and motivated this candidate. The candidate now passes
the macOS source gates and an isolated install/no-op/read-only/self-test/smoke
chain. A fresh interactive Codex CLI 0.149.0 task then trusted all eight Hooks;
`UserPromptSubmit` and `Stop` ran successfully, the fixed reply returned, and
private state was written with mode `0600`.

Native Windows applied exact candidate
`40987d48d6a6f7a8ea8b3ae6e468c472170748a4` through the pinned consumer into
the real Codex home. The managed upgrade, strict second no-op, read-only
readback, eight-Hook self-test, lifecycle smoke, PowerShell launcher, and fresh
interactive trust all passed. Historical 0.8.3/0.8.5/0.8.6/0.8.7 live trees
stayed byte-wise unchanged. The new staging/live/archive trees retained 41
files without Git or bytecode residue, and all 15 product files match across
source, staging, live cache, and archive. The exact downstream acceptance
commit and its CI passed separately. PR, main, tag, Release, and downstream
final-pin evidence remain distinct publication surfaces.

## 0.8.7 release status

Version 0.8.7 changes only managed cache-upgrade preservation. Product parity
continues to ignore bytecode and other non-product files, and trusted archives
continue to authenticate only product bytes. Before a Codex refresh that may
replace the complete cache root, the installer separately snapshots any
all-file difference between an indexed historical live tree and its archive.
The snapshot is path- and SHA-256-bound, lives outside the replaceable root,
and is removed only after the same historical live path is restored exactly.

An interrupted snapshot remains recoverable. Read-only inspection reports it
without writing; a later managed apply restores it before inspecting current
plugin state. Invalid transaction metadata, embedded Git metadata, symlinks,
or product drift fail closed before `codex plugin add`.

Native macOS source validation passes the repository/privacy gates, 206 tests
with two capability-aware skips, eight-Hook self-test, Ruff, external-cache
compilation, and diff checks. A real Codex CLI 0.149.0 isolated upgrade creates
an actual 339,172-byte `.pyc` in the 0.8.6 live tree, then applies candidate
implementation commit `285c3905bcf20a1c326761cfe719d02c4dcf06c0`. The old live all-file
SHA-256 snapshot remains unchanged through upgrade, no-op, read-only readback,
and the new installed smoke; its trusted archive remains product-only. The new
staging/live/archive trees match, and the smoke runs without an outer bytecode
guard without changing the new live snapshot. Exact candidate commit
`d91a663af20623c1a38d69e3a062903f9e30e673` passes the 12-job PR CI matrix,
HOL Scanner, and plugin scanner.

Native Windows acceptance installed that exact candidate in the real Codex
home. All pre-existing 0.8.3, 0.8.5, and 0.8.6 historical live-tree file/hash
snapshots remained unchanged across apply; the already-lost 0.8.5 `.pyc`
remained absent rather than being recreated. The new smoke left the 0.8.7
all-file snapshot unchanged, and all 13 product files match across source,
staging, live cache, and archive with no forbidden residue. The exact downstream
acceptance commit and its CI passed separately.

## 0.8.6 release status

Version 0.8.6 changes only the installed lifecycle smoke. Its final validation
step directly imports the installed runtime with bytecode writing disabled in
the smoke process itself, so callers do not need an outer
`PYTHONDONTWRITEBYTECODE=1` or `python -B` guard to keep the immutable plugin
root clean. The setting is restored after the import.

Native Windows 0.8.5 passed the managed upgrade, no-op, read-only, self-test,
lifecycle assertions, and manifest-parity gates, then correctly stopped when
the old smoke wrote one ignored `.pyc` artifact into the live cache. Ignoring
bytecode in product manifests prevents false source drift; it does not make an
acceptance tool's live-cache mutation acceptable. Version 0.8.6 adds an
environment-independent no-bytecode regression. Native Windows 0.8.6 later
failed during managed apply because the Codex refresh replaced the cache root
and the product-only archive restoration omitted that historical `.pyc`.
No-op, smoke, and parity were not continued. This is the distinct preservation
defect addressed by the 0.8.7 candidate; it is not inferred away by macOS or CI.

Native macOS source validation passes the repository/privacy gates, 202 tests
with two capability-aware skips, the eight-Hook self-test, Ruff, compilation,
and diff checks. An exact-candidate isolated install passes a strict second
no-op, installed self-test, source/staging/live/archive parity, and the full
smoke without an outer bytecode guard while preserving an all-file SHA-256
snapshot and leaving no Git or bytecode residue. Publication and downstream
native acceptance remain separate evidence surfaces.

## 0.8.5 release status

Version 0.8.5 keeps every runtime, schema, protocol, classifier, and Hook
contract from 0.8.4. It extends only marketplace migration recognition for
commit-addressed pinned consumers: a previous checkout or sanitized staging
root is eligible only when it is a direct child of the managed
`CODEX_HOME/upstreams/context-guard` directory, has the exact commit/staging
name shape, and declares the same plugin repository as the current source.

Version 0.8.4's direct-checkout and isolated installation paths pass, but a
real pinned downstream 0.8.3-to-0.8.4 pin raise exposed that the old and new
immutable checkout paths differ. Version 0.8.5 corrects that limitation,
fails closed for unrelated roots, and preserves read-only no-write behavior.
An exact-commit isolated consumer migrated from 0.8.3,
preserved both versioned cache/archive sets, passed installed lifecycle and
self-test, then completed a strict no-op and normal read-only readback.
Default-home acceptance, CI, tag metadata, and GitHub Release metadata remain
separate evidence surfaces.

## 0.8.4 release status

Version 0.8.4 changes the installer and cache lifecycle without changing the
eight Hook events, schema 7, execution protocol 1.0.0, Proof protocol 1.0.0,
Stop protocol 1.1.0, or classifier 2.3.0. The managed installer registers the
marketplace at a sanitized, manifest-verified staging copy rather than at the
immutable Git checkout, so a Codex cache refresh cannot copy checkout `.git`
metadata into the live versioned cache.

An existing checkout registration requires one managed `--apply`. That run
atomically creates or refreshes staging, repoints the marketplace, and repairs
an affected live cache only from its trusted archive. A non-apply check remains
read-only and reports the exact `--apply` remediation. Historical caches,
archives, task ledgers, and private plugin data are preserved.

Native Windows real-CLI testing covers the original defect, fresh registration,
checkout-to-staging migration, already-embedded `.git` repair, strict no-op,
and read-only diagnosis. Native macOS independently covers the public source
gates and an isolated 0.8.4 install/no-op/lifecycle chain. CI, HOL, a downstream
consumer pin, a default-home migration, tag metadata, and GitHub Release
metadata remain separate evidence surfaces.

## 0.8.3 release status

Version 0.8.3 can keep an adopted project's instruction sources and execution
plan aligned across a long task. It records the user as the source of task and
write authority, `AGENTS.md` or selected Skills as workflow sources, Codex Plan
as a revisable execution arrangement, and tool/file/image/public readback as
factual evidence. A workflow source, model plan, or successful tool result
cannot expand the user's authority.

For example, an adopted publishing Skill can be bound by exact source hash,
while an optional Codex Plan binding records the current plan meaning. If the
Skill or plan later changes, the previous binding is marked for review rather
than silently reused. The root-user-only `context-guard adopt` control accepts
only a deterministic, project-relative, hash-only manifest; ordinary prose
cannot activate it. Internally, schema 7 stores bounded source metadata,
phases, gates, authorization candidates, drift, coverage, ticket namespaces,
unified-exec sessions, and delegated actors.

The Hook surface remains the same eight events. The release records and restores
the adopted relationships and checks them at completion; it adds no
`PreToolUse`, tool interception, ticket reservation in normal lifecycle,
commit/publish action, or authority for uncovered surfaces. Source validation,
privacy audit, isolated install, native macOS acceptance, downstream consumer
pinning, CI, tag, and GitHub Release are separate claims.

Native macOS source validation passes the repository contract and privacy
audits, 192 tests with two capability-aware skips, the source self-test, Ruff
0.16.1, compilation, and `git diff --check`. An isolated Codex CLI 0.149.0 home
passes first install, source/cache parity, strict second-run no-op, installed
schema-7 lifecycle smoke, and the installed eight-Hook self-test. A downstream
configuration consumer independently verifies the exact public Git commit and
manifest, installs 0.8.3 into the default home, enables the public identity,
disables the old private identity without deleting its caches, and passes a
strict second no-op plus source self-test.

Native Windows source validation passes with Python 3.12.10: the repository
contract and tracked-tree privacy audits, 192 tests with one capability-aware
symbolic-link skip, the source self-test, Ruff 0.16.1, compilation, and
`git diff --check`. The Windows consumer independently verifies the exact
public commit and manifest, installs `context-guard@codex-context-guard` 0.8.3,
passes source/cache/archive parity, installed schema-7 lifecycle and eight-Hook
self-tests, and a second strict no-op. The old private identity is disabled
without deleting its versioned live/archive cache set. These native macOS and
Windows results do not substitute for a fresh trusted Hook task, CI, tag, or
GitHub Release.

A normally trusted fresh Codex CLI 0.149.0 task on macOS, with no trust bypass
and Python 3.12.2 selected on `PATH`, loaded the public 0.8.3 eight-Hook runtime.
Its root-user adoption control activated the schema-7 contract with
`integrity=ok`; the deterministic candidate became active, the natural-language
candidate remained non-authoritative, and no action ticket or denial was
created. Main and tag CI/HOL, tag metadata, and GitHub Release metadata remain
separate publication evidence.

## 0.7.7 release status

The 0.7.7 release keeps schema 6, Proof protocol 1.0.0, Stop protocol 1.1.0,
Python 3.10+, and the exact eight-Hook wire. It corrects false subjects derived
from slash-delimited prose and URL fragments, narrows generic Chinese apply
wording so it does not imply a UI surface, and treats a valid structured
`view_image` image data URL as successful visual evidence. Classifier metadata
is 2.2.1.

Native Windows validation passes repository validation, the tracked-tree privacy
audit, sibling parity, 170 tests with one capability-aware skip, the eight-Hook
source self-test, Ruff 0.16.1, compilation, and `git diff --check`. An isolated
Codex CLI 0.146.0 install passes first install, source/cache parity, strict
second-run no-op, the installed eight-Hook self-test, and lifecycle smoke.
Native macOS passes the same public source gates with two capability-aware
skips, the source self-test, and the same isolated install/no-op/lifecycle
chain. A normally trusted public fresh-CLI Hook task was not repeated for this
patch. Main and tag CI/HOL remain separate source-automation evidence and do
not substitute for either native result.

## 0.7.6 release status

The 0.7.6 release keeps schema 6, Proof protocol 1.0.0, Stop protocol 1.1.0,
and the exact eight-Hook wire. Classifier 2.2.0 distinguishes current-task
completion assertions from hypotheticals, attributed quotations, framed
examples, questions, and trailing negations, while recognizing plural and
quantified completion claims and explicit first-person reporting. Versions
0.7.4 and 0.7.5 bound negation to the latest explicit assistant-future segment,
so an authorized action after “but I will ...” remains visible, and
review/configuration verbs are not discarded merely because they mention
documentation. The Hook entry now fails closed on Python older than 3.10.

The shared runtime and its regression contract have been synchronized into this
public source tree. Scoped native Windows verification for this public commit
passes repository validation, the tracked-tree audit, sibling parity, the 168
test suite with one capability-aware skip, Ruff 0.16.1, compilation, and an
isolated first-install/strict-no-op/installed-lifecycle chain. Native macOS
passes the public repository gates, 168 tests with two capability-aware skips,
the source self-test, and the same isolated install/no-op/lifecycle chain. A
normally trusted public fresh-CLI Hook task was not repeated for this patch.
Main and tag CI/HOL remain separate source-automation evidence and do not
substitute for either native result.

## 0.7.3 release status

The release retains Stop protocol 1.1.0, classifier 2.0.0, and the exact
eight-Hook wire. Schema 6 adds deterministic verification contracts, hash-only
multimodal assets, and Proof protocol 1.0.0. Enforced contracts reject
successful evidence with the wrong item, subject, surface, freshness,
capability, visual readback, or scope coverage. Unsupported contracts are
auditable `legacy_fallback`, not claims of arbitrary semantic understanding.

The 0.7.3 compatibility gate additionally covers ordinary shell/search text
containing private subcommand names, qualitative `all`/`完整` wording that must
fall back, prompt-derived scope cardinality, once-per-prompt transcript scans,
and recovery clipping that cannot remove the completion rule. It also proves
that denied or out-of-scope visual mutation wording does not create a result
readback obligation, while an affirmative mutation clause still does, and that
an explicit 70-item scope is not narrowed by five attachments. The eight Hook
definitions remain byte-identical to 0.6.3. Current source acceptance includes
schema-5 migration, local/data-URL image
hashing and dimensions, transcript-tail supplementation, no-byte persistence,
Chinese/English positive and negative cases, adversarial wording, wrong-surface
and cross-item rejection, and the anonymized 48-of-70 subset incident replay.
Scoped native macOS and Windows acceptance passed for the frozen 0.7.3 source,
installation, archive, strict no-op, and installed lifecycle boundaries. The
release is published from the exact validated `main` commit as `v0.7.3`; CI
and HOL verify the source commit and tag separately and do not substitute for
either native run.

## 0.6.3 release status

The release carries the 0.6.2 schema-5 terminal-control policy and private
control-intent parsing without changing their runtime bytes. Legacy `continue`
remains accepted but cannot force a retry; explicit prompt-bound persistence
and uncheckpointed whole-task completion remain the only correction-turn
gates. Protocol-1.0.0 in-flight controls are discarded on load while the
durable ledger is preserved. The 0.6.3 package adds fail-closed cache lifecycle
repairs for indexed live drift and legacy non-product Git metadata.

The source suites, deterministic 10,000-transition safety lattice, quoted-shell
regressions, complete sibling parity, isolated installation, and scoped native
macOS and Windows fresh-Hook runs pass against the frozen package commits.
Normally trusted private/public identities, without bypass, pass `user_wait`,
completion checkpoint consumption, explicit persistence, terminal legacy
continue, negative controls, and manual schema-5 `/compact` recovery; installed
and isolated source/live/archive lifecycles also pass. CI did not substitute for
either native platform gate. The release is merged into `main`, tagged as
`v0.6.3`, and published as a GitHub Release from that exact validated commit.

Version 0.6.2 was installed during release acceptance before the final
manager lifecycle bytes were frozen. Its cache remains immutable; it was never
tagged or released and is superseded by 0.6.3.

## 0.6.1 release status

| Platform | Source automation | Installed lifecycle | Fresh trusted Hook runtime | Current claim |
| --- | --- | --- | --- | --- |
| macOS | local validation passed against frozen private/public runtime inputs | private source/live/archive and installed lifecycle pass; isolated public first-install/archive/no-op/lifecycle and all Context Guard doctor subchecks pass | normally trusted private and public identities, without bypass, pass `user_wait`, completion checkpoint, and manual schema-5 `/compact` recovery | scoped native macOS acceptance; release-source and tag automation are tracked separately |
| Windows | private Hook runtime 107 tests pass with one capability-aware successor-pack symlink skip; manager 16, public-export 3 with one capability skip, parity 5, and four-class share-boundary 20 with one capability skip pass; public validation, privacy audit, Ruff 0.16.1, in-memory compile, and 128 tests pass with one capability-aware symlink skip | frozen private/public runtime inputs match; private source/live/archive, lifecycle, self-test, and strict no-op pass; an isolated 0.5.1 -> 0.6.0 -> 0.6.1 archive/index/lifecycle chain and direct private/public doctor subchecks pass | normally trusted private/public identities with the exact eight-Hook wire each passed raw-receipt `user_wait`, completion checkpoint, and manual schema-5 `/compact` recovery; isolated standard-browser OAuth was logged out and cleaned up; no project writes or continuation occurred | scoped native Windows acceptance with one OS-token capability skip; release-source and tag automation are tracked separately |
| Linux | per-commit public CI is the automated source gate | not yet validated by CI or a native Linux run | not claimed | source CI only; installed lifecycle and native desktop behavior are not claimed |

CI runners validate source behavior and packaging contracts. They do not prove
an installed cache, persisted Hook trust, real `/compact`, or native endpoint
behavior on macOS, Windows, or Linux. The macOS and Windows rows record bounded
native release evidence. Capability-aware skips remain
visible rather than being silently upgraded into platform support claims.
Remaining cells may be upgraded only after the exact frozen private/public
commits, commands, versions, and results are recorded in `LOCAL_ACCEPTANCE.md`.

## Consumed 0.6.0 candidate

Version 0.6.0 was installed for native macOS evaluation but was never tagged or
released. In a normally trusted fresh Codex CLI 0.146.0 Code Mode task,
`PostToolUse` received the successful private command's marker as raw stdout
without a structured exit status. A bare marker is intentionally not a generic
success signal, so the outcome remained unknown and two valid
`stage-disposition` attempts failed closed instead of staging. The default-yield
path kept unresolved requirements pending; the defect did not authorize
completion.

That failed the real fresh-runtime release gate. The installed 0.6.0 live cache
and archive remain immutable recovery artifacts: they must not be overwritten,
deleted, or patched in place, and no `v0.6.0` tag or GitHub Release may be
created. Version 0.6.1 added the final success receipt. The bounded macOS and
Windows runtime paths above underpin the 0.6.3 release; source and tag
automation remain separate evidence.

## Accepted 0.5.1 baseline

| Platform | Automated tests | Installed lifecycle | Fresh trusted Hook runtime | Current claim |
| --- | --- | --- | --- | --- |
| macOS | private 87 Hook tests (86 pass, 1 Windows-only skip), private combined 111 tests, and public standalone 108 tests (107 pass, 1 skip), repository validation, public-tree audit, complete share-boundary/parity, Ruff 0.16.1, and source compilation pass | private persistent 0.5.1 cache/archive and isolated public 0.5.1 install/no-op/archive/lifecycle verified with Codex CLI 0.146.0 | fresh private-identity task loaded classifier 1.0.1 without trust bypass and ended a user-dependent handoff with zero continuations and no project writes | native private 0.5.1 runtime plus isolated public lifecycle verified; fresh public-identity Hook trust was not repeated |
| Windows | native 0.5.1 source and installed-cache Hook suites each ran 87 tests with one capability-aware symbolic-link skip; all 16 manager, 3 export, 5 parity/share-boundary, and 108 public tests with one skip passed with repository/privacy/Ruff gates | source/cache parity, isolated same-version first-adoption, 19-version live/archive audit, installed lifecycle, eight-Hook self-test, unified validation, and doctor verified with Python 3.12.10 and Codex CLI 0.146.0 | fresh normally trusted 0.5.1 runtime returned the conditional user handoff once with classifier outcome `allow_user_handoff`, derived open items, zero continuations, and no project writes | native private 0.5.1 runtime plus isolated public lifecycle verified; fresh public-identity Hook trust was not repeated |
| Linux | 0.5.1 local source validation is portable; per-commit public CI remains the automated Linux evidence gate | isolated lifecycle is exercised by the public validation workflow | not claimed | CI and isolated lifecycle only; no native desktop claim |

The historical v0.4.9 and native Windows 0.5.0 evidence also remain in
`LOCAL_ACCEPTANCE.md`. The accepted 0.5.1 Windows claim is based on a separate
same-version native run rather than an inference from 0.5.0, macOS, or CI; it
does not validate the 0.6.1 release line.

Do not change a pending cell to verified without preserving the command, result,
plugin version, Codex version, and source/cache parity evidence in the release
acceptance report.

## Hook lifecycle requirements

The plugin defines exactly eight events: `UserPromptSubmit`, `PostToolUse`,
`PreCompact`, `SessionStart`, `SubagentStart`, `SubagentStop`, `Stop`, and
`SessionEnd`.

Plugin installation does not automatically trust Hook commands. Users must
inspect and trust the current definition, then start a fresh task. The 0.6.x
line adds a private CLI/state protocol but no Hook event, matcher, or Codex Hook
payload field. An old active task may retain an absolute path into an older
versioned cache; the provided installer therefore retains live historical
caches, archives them under the versioned `cache-archive` contract, and rejects
same-version source drift. A 0.6.1 install must preserve every 0.5.x and 0.6.0
live cache and archive. Open tasks that still reference an absolute 0.6.0 path
continue on those immutable bytes; only a fresh task may load 0.6.1.

## Historical 0.6.1 release gates

Version 0.6.0 is ineligible for a public tag. Before any 0.6.1 tag:

1. all repository contract and public-tree audits pass;
2. schema-5 protocol regressions pass for all four dispositions, default yield,
   checkpoint priority, control replacement, anti-forgery boundaries, the
   two-continuation cap, migration, and compact recovery;
3. shared-core parity binds the exact frozen private and public commits;
4. the isolated installed lifecycle smoke passes against a new 0.6.1 cache
   while all 0.5.x and 0.6.0 live/archive trees remain intact, including a
    second strict no-op run;
5. the accepted macOS source/install/archive, private/public trust,
   `user_wait`, checkpoint, and manual compact/recovery evidence is preserved;
   the complete native Windows source, installed, fresh-trust, disposition,
   doctor, archive, raw-receipt checkpoint, and real compact/resume evidence is
   recorded separately;
   bare-marker and failure-first negative cases remain rejected, and CI is not
   substituted for either native run;
6. remote Git marketplace packaging is checked because the root-level
   marketplace copies the fresh repository metadata into its isolated cache;
7. public CI and HOL pass on the final frozen public commit; and
8. tag and GitHub Release creation receive separate explicit authorization;
   that authorization was granted on 2026-08-11 for the exact accepted 0.6.1
   release commit after all preceding gates pass.
