# Versioning policy

The release entries begin with the newest version. Historical candidate
sections preserve the status of their specific source revision at the time of
review; a later release of the same version does not change that evidence.

## 0.19.2 — 2026-12-26

The only Python runtime edits from 0.19.1 update version literals. The task schema stays at 13, Stop at 5.0.0 and proof at 1.0.0. Both launcher forms and all nine Hook events are unchanged. The updated package has its own manifest and cache slot.

## 0.19.1 — 2026-12-25

This patch changes Chinese reply interpretation when checking whether Codex
claims the whole task is done. The state schema stays at 13, Stop at 5.0.0
and proof at 1.0.0. The nine Hook events and both launcher forms stay the
same. No session migration is introduced. The runtime differs by more than
version fields, so the [stopped-client upgrade](UPGRADE_0_19_1.md) applies.

## 0.19.0 — 2026-12-13

Version 0.19.0 keeps private state schema 13, Stop 5.0.0 and proof
1.0.0. The nine Hook event names and both launcher command forms are unchanged.
A new private `prompt-transaction/v1` file can temporarily hold a complete
proposed state and the hash of its committed predecessor. Only a compatible
writer may resume it. Evidence can identify its source prompt or record an
unknown origin. Existing completed items retain their recorded outcomes.
The optional completion-attempt flag session_resume_turn and matching
prompt metadata preexisting_resume_turn default to absent on older records.
The new reader accepts those records without rewriting immutable prompts.
The prior schema validator rejects the extra attempt field. Do not downgrade
a live session or assume between-turns compatibility.

## 0.18.0 — 2026-11-15

Version 0.18.0 extends the installation lifecycle with an optional between-turns route for a strictly compatible upgrade at the stable marketplace identity. It uses versioned v2 plan, result and journal contracts; the stopped-host v1 route remains available. The operator pauses new turns during the switch, and the tool checks old runtime activity before the official installation. Its observation is not a lock on future work.

The compatibility gate compares the retained old artifact, installed old files and new runtime. Relative to the reviewed 0.17.3 runtime, the only permitted changes under `hooks/`, `assets/`, `skills/` and `scripts/` are the exact product and validator version literals; the plugin manifest may change its version field. Schema 13, Stop protocol 5.0.0, Hook behavior, retention behavior and the default business-tool path remain unchanged. Exact package, installed and native results must be checked separately.

The source-checkout tools also retain bounded stopped-host continuation, same-path host re-identification with signing-source checks, exact-commit CI reuse and portable acceptance identity improvements from the unpublished 0.17.4 candidate. The earlier candidate was not released. The new version and packaged documents require a new distribution manifest, runtime-tree digest and release artifact. Consumed caches remain immutable; an official cross-version add may remove the old slot.

## 0.17.3 — 2026-11-14

The daily-upgrade operator tool adds the private
`cg-daily-upgrade-plan/v1`, `cg-daily-upgrade-result/v1`,
`cg-daily-upgrade-journal/v1`, `cg-daily-loaded-probe/v1` and
`cg-host-process-inventory/v1` contracts under `tools/validation/`.
They do not alter schema 13, Stop protocol 5.0.0, the nine Hook commands,
retention behavior or the default business-tool path. The new source tooling
requires its own native checks.

Version identifiers and packaged reader documentation change from 0.17.2,
so this release has a new distribution manifest, runtime-tree digest and
release artifact. Prior behavior results retain their original input identities;
new artifact, installation and daily-loading evidence are separate.

## 0.17.2 — 2026-11-11

Retention behavior changes: default-automatic maintenance with a durable
opt-out (`cg-retention-optout/v1`, `cg-retention-trigger/v1`,
`cg-retention-trigger-claim/v1`, `cg-retention-policy/v1` gains the
`policy_source` resolution). The nine Hooks, schema 13 and Stop protocol
5.0.0 are unchanged; SessionEnd now dispatches a bounded detached
maintenance child after saving state when the effective policy allows it.
Changed runtime bytes require a fresh distribution manifest and artifact
identity. The 0.17.1 release and its checksums are tied to the published
tag.

## 0.17.1 — 2026-11-09

Schema 13, Stop protocol 5.0.0, the nine Hook events, and the default
business-tool path without execution approval are unchanged; no state
migration runs. New or changed versioned contracts relative to published
0.17.0:

- Version metadata advances to 0.17.1; changed metadata bytes require a fresh
  artifact identity and consumed 0.17.0 caches stay immutable.
- Repository-owned validation tooling for native upgrade acceptance:
  `cg-native-upgrade-plan/v1` and `cg-native-upgrade-acceptance/v1` with
  explicit per-round old/new version bindings (`NEW_VERSION`, accepted old
  marketplaces and published-ZIP provenance, including the stable-identity
  in-place route), thin POSIX sh and PowerShell 5.1/7 launchers over the same
  testable cores, and the `cg-windows-retention-native/v2` plus
  `cg-retention-scheduler-native/v2` batch tools with their consumer
  re-derivation. A release round rebinds the frozen constants in its own tool
  commit; tool bytes do not retroactively relabel earlier native results.
- Repository-owned private-state migration tooling
  (`cg-guard-state-migration/v1`, plan `cg-guard-state-migration-plan/v1`):
  read-only inventory and plan by default, copy-only apply under source and
  target lifecycle locks, digest-diff conflict isolation outside the data
  root, digest-bound verify, and a compensating restore bound to one run's
  manifest. This tool is outside the runtime-tree roots and changes no Hook,
  schema, or installed artifact.

## 0.17.0 — 2026-11-06

Schema 13,
Stop protocol 5.0.0, the nine Hook events and the default business-tool path
without execution approval are unchanged; no state migration runs. New or
changed versioned contracts relative to published 0.16.1:

- Clause derivation 1.1.0 (planning-only scope; one current-action rule).
- Host transcript reading: one strict JSON interpretation for every row
  size (duplicate member names and non-standard constants are refused;
  oversized rows are recognized by a complete bounded grammar whose member
  names are decoded with escape semantics).
- Retention maintenance: `cg-retention-policy/v1`, `cg-retention-manifest/v1`,
  `cg-retention-report/v1`, `cg-retention-tombstone/v1`, and the quarantine
  record `cg-retention-quarantine/v3` with the four-state machine
  `planned`/`quarantined`/`restore_planned`/`purge_planned`. R1 candidate
  `v2` records (never published) stay readable for their two states; any
  other record is treated as unknown and protects its object and name.
- Opt-in schedule ownership manifest `cg-retention-schedule/v1` under the
  data root's `.locks`; the macOS entry is a LaunchAgent loaded with
  `launchctl bootstrap`, the Windows entry a Task Scheduler XML definition.
- Durable discovery (plan D1): `cg-retention-discovery/v1` state and
  `cg-retention-discovery-snapshot/v1` snapshots under `.locks`; journal
  records are `<name>\t<crc32>` lines. Bare-name lines written by earlier
  0.17.0 candidates are read as hints and trigger a checked generation; no
  published release wrote any of these files.
- Quarantine records (`cg-retention-quarantine/v3`) carry an
  `object_stamp` (`{"kind": "birth"|"ctime", "ns": int}`) bound when the
  object becomes quarantined; purge refuses a bound name whose stamp no
  longer matches. Under the user-approved identity capability boundary
  (plan D2), a creation-time stamp (`birth`) is the only binding that
  proves identity: new quarantines always bind one (an object whose
  creation time cannot be read is protected before the intent and the
  rename, reported as `identity_unverifiable`), while records without a
  stamp, or bound only to a change time (`ctime`, earlier candidates),
  are retained and skipped — never upgraded, purged or restored from
  their directory layout or from whatever now occupies their names; the
  purge summary reports them under `purge_identity_unverifiable`. The
  selection manifest (`cg-retention-manifest/v1`) entries carry the same
  selection-time `object_stamp` and apply re-verifies it. The discovery
  snapshot is written with LF bytes on every platform; a CRLF snapshot is
  `corrupt`.
- Validation tooling: `cg-retention-native-batch/v4` (R6) records purge
  outcomes per object before any later dispatch and the consumer re-derives
  them; `v3` results are not accepted as `v4` evidence.
- Validation tooling: `cg-retention-native-batch/v3` adds three
  fresh-process scenarios (real-executor discovery within capacity, honest
  capacity report beyond it, purge progress) to the nine per-object
  scenarios and re-derives their facts in the consumer; `v2` (R2) and `v1`
  (R1) receipts keep their own identity and are not accepted as `v3`
  evidence.
- The marketplace identity moves to the stable `codex-context-guard`.

## 0.16.1 — 2026-11-03

This document describes version 0.16.1. Public availability is determined
independently by [GitHub Release readback](https://github.com/GreenLv/codex-context-guard/releases).

This compatible patch release keeps Schema 13, Stop protocol 5.0.0, the nine
Hook events, matchers, and the default business-tool path without execution
approval unchanged; no state migration runs. Observable changes relative to
published 0.16.0: acceptance classification now masks only complete locators
(paths, filenames and URLs, including complete locators inside quotes), so path keywords
no longer create acceptance items or raise the activation score while item
text, hashes and spans keep the original bytes; the historical incident
coverage checker gains an explicit `--release-gate` consumer that fails
closed (exit 3) unless the report is valid, the coverage gate closes and every
required node of every active row passed; plugin listing metadata adds the
Skill frontmatter license and the `interface.logo` field while
`interface.screenshots` stays omitted under the officially optional contract;
session retention cleanup remains disabled and the gap is documented in
[Retention cleanup follow-up](RETENTION_CLEANUP_FOLLOWUP.md). Post-release
maintainer changes already merged to `main` (HOL scanner Action upgrade with
report-version binding, `actions/setup-python` bump, bounded acceptance
probes, risk-selected CI coverage, scoped performance contract) are folded
into this version's changelog. Changed runtime bytes (including
`scripts/` and listing metadata) require a fresh artifact identity; consumed
0.16.0 caches stay immutable.

## 0.16.0 — 2026-11-01

This document described version 0.16.0. Public availability is determined
independently by [GitHub Release readback](https://github.com/GreenLv/codex-context-guard/releases).

The Windows launcher loads its required system PowerShell modules explicitly.
Its Python lookup suppresses unrelated module auto-discovery only during the
lookup and restores the caller's global preference, including its absence.
Loaded aliases/functions, PATH/PATHEXT ordering, interpreter checks and the
original 30-second Hook acceptance limit remain unchanged. These candidate
runtime bytes require a new artifact identity and affected native evidence.

This minor release addresses the 2026-10 engineering review (F01–F10, D01).
Schema 13, Stop protocol 5.0.0, the nine Hook events, matchers, and the
default business-tool path without execution approval are unchanged; no state
migration runs. Observable runtime changes relative to published 0.15.1:
field-aware structured-credential redaction plus private-path scrubbing in
derived evidence and exports; exclusive never-overwriting exports that never
change project directory permissions; fail-closed private permission
establishment (POSIX mode verify; Windows protected DACL set plus read-back on
directories through native APIs, no per-file ACL on the write path, no
PowerShell in the Hook hot path); official Codex marketplace installation under experimental identity
`codex-context-guard-v016`, with the custom installer and its staging, archive
repair and rollback removed; existing interpreter binding reads remain but
automatic creation is removed; validated injective
session-identity encoding with load-time identity verification (missing ids
refused, old underscore-merged directories no longer addressed; concurrent
case-only first creations share a separate admission lock before directory
creation, preserving existing lifecycle lock names and the caller deadline); the
direct-command data root following `CODEX_HOME` (`<home>/context-guard`) when
no explicit root is set; disabled session retention deletion (SessionEnd still saves current state and
recovery; the cleanup CLI exits 2 and direct deletion APIs reject the call;
existing data remains, with no automatic 30-day deletion or storage cap);
and observability-only handling of repeated inputs: UserPromptSubmit events
are never collapsed (the hook payload carries no per-message identity), and
a repeated (session, turn, prompt-bytes) shape is recorded only as a bounded
text-free `prompt_replays` diagnostic. The optional ledger adds no schema
migration; 0.15.x readers ignore it under the existing content-hash rules.
Native Windows DACL facts and real host re-delivery behavior are separate
gates from these source-level checks. Changed runtime bytes require a fresh isolated HOME for installation
evidence; consumed 0.15.1 caches stay immutable.

Version 0.16.0 also separates literal locator bytes from
scope intent. Full-scope words, negation and counts are derived from the
non-locator prose; subjects, readback targets and immutable source records
retain the original bytes. Explicit prose scope still uses the same coverage
contract. Normal locked Hook writes may re-derive an affected pending
`scope_not_constructible` fallback only from its verified immutable source;
read-only committed snapshots, terminal history and unavailable sources are
not rewritten. This adds no fields or migration and leaves Schema 13, Stop 5.0.0
and the nine Hooks unchanged. Candidate revisions retain distinct full-source
and runtime digests; installation and native evidence for earlier bytes do
not transfer to this repair, which requires a fresh isolated HOME.

## 0.15.1 — 2026-10-05

This compatible patch repairs the two reproduced 0.15.0 incidents
(CG-0151-HOOK-REPAIR): ordinary-pause resume recognition and the
checkpoint-status diagnostic contract. Schema 13, Stop 5.0.0, the nine Hook
events, `sessions-v2`/legacy routing and the writer kernel lifecycle lock are
unchanged; no state migration runs. Observable runtime changes: pause/resume
classification shares one clause-anchored contract (polite softeners stay
ordinary pauses; polite, direct-address and mid-sentence resumes match;
only a negation of the resume action itself blocks), and the checkpoint-status
CLI subcommand and the PostToolUse recognition path enforce one explicit
option contract (documented options accepted; abbreviations, duplicates,
missing values and mode conflicts rejected on both surfaces). The
checkpoint-status read path consumes a write-free committed snapshot with
bounded retries instead of the repairing session-lock loader, and an older
state schema fails the diagnostic explicitly instead of migrating in memory.
All status modes bind the fd-loaded state identity and revalidate the same
revision, turn, private binding and applicable sources after projection; query-time
changes fail explicitly. Incident capture mapping rejects missing or wrongly typed
observations before boolean evaluation. The advanced command inventory uses the explicitly queried data root for all four commands; Hook-generated discovery retains its ambient root contract. These checks add no persisted fields. Windows committed-state diagnostics request delete sharing with read-only access
and reject reparse objects before transferring native-handle ownership to the
CRT descriptor. Committed-state publication alone uses user-mode
FileRenameInfoEx with replace-existing and POSIX semantics on Windows; fsync,
same-directory atomic visibility and kernel ownership remain required.
Unsupported or denied publication fails without legacy fallback.
Unpublished candidate revisions may share this version number; full commits
and the runtime-tree digest identify revisions, and changed bytes install in a
fresh isolated HOME. Tools-only validation-helper, test, workflow and reader
revisions retain their own full commit and input digests. Changes outside the
runtime-tree roots do not change that digest or relabel earlier installed/native
results; source/plan identities and affected validation inputs remain distinct.
The reviewed ACL tooling source is `329e5947cc5df0fbb865137aeb745e9e378359fa`. It does not change schema, protocol, Hook definitions or the 43-file runtime. The explicitly selected `distinct-source32` profile uses `incident-acl-mechanism-matrix/v3` and `distinct-read-source-retention/v3`; it binds different constructed read-source entries from v1/v2 and does not claim permission-equivalent coverage. Earlier profiles, failed native observations and their source identities remain unchanged. Source and SDK-mock checks do not establish actual Windows API or ordinary-tool behavior; changes to native fixture construction, executed helper inputs or permission operations require new affected-input native evidence even when runtime bytes match. The collector-only successor `66e90790c1ef972cd2cc8b084025f736ffe1b6a6` restores using independent state while preserving the exact signed request. Accepted Windows evidence retains execution commit `329e594` and mapping commit `66e9079`; strict remapping of the frozen original inputs is not a new native collector run. The runtime, helper, request digest and full gate contract are unchanged.

## 0.15.0 — 2026-10-02

This minor version changes the session-storage and upgrade contract. New sessions
use `sessions-v2` and stable kernel lifecycle locks outside deletable session
subtrees. Legacy `sessions` remain with their original runtime; the new runtime
reads them without repair and refuses writes. No migration or legacy cleanup is
provided. Retain consumed caches and verify actual host continuation before
upgrading existing tasks. A SessionEnd timestamp is not a terminal-state fence.

Schema 13, Stop 5.0.0 and the nine Hook events remain unchanged. Runtime,
installer parity and native acceptance must bind the new runtime digest; earlier
0.14.3 acceptance cannot certify these bytes. Same-process lazy delegation,
bounded event-local caches and `checkpoint-status --commands` are observable
runtime changes. The default standard/strict path still adds no execution approval.

## Commentary native replay profile candidate

The repository-owned `native-acceptance/v2` result schema now permits the
separate `commentary_chain/v1` profile. It does not change the six existing
`host_behavior` gates or the installed plugin runtime. The profile consumes a
frozen completed native run with raw RPC, trace, Hook, product and review
evidence. Its original execution commit/runtime digest and later mapping-tool
closure digest are distinct identities. A fresh zero-model replay may observe
durable recovery at its own time; it does not rewrite the original run.
Missing or contradicted evidence remains pending or failed. Source-only tool
changes do not retroactively establish native acceptance or require refreshing
an immutable installed cache.

## Independent review ledger candidate

`answer-review/v2` adds explicit independent-review capture and a read-only
information-scope consumer. It leaves core schema 13 and Stop 5.0.0 unchanged:
no durable core completion field is added or migrated. Old state with no review
ledger follows existing behavior. Every read revalidates source and current
authority; unsupported or damaged records remain unknown. Collector code bytes
are pinned inside captures, so changed adapter bytes invalidate old review
receipts. Candidate repairs published as 0.14.2 required new isolated
installation evidence. No existing cache or historical receipt is overwritten.


## 0.14.3 — 2026-09-29

- Runtime `PRODUCT_VERSION` `0.14.3`; schema 13, Stop 5.0.0 and all protocol
  constants unchanged. The runtime tree digest changes (event-scoped Stop
  evaluation context, information-grammar extension); consumed 0.14.2 caches
  stay immutable.
- Observable behavior changes: long-session Stop latency (event-scoped reuse
  with per-phase invalidation), a `consumed_source_changed_before_commit`
  integrity outcome when a consumed prompt record changes between read time
  and commit, and delivery closure for bounded Chinese why-interrogative
  information requests.

## 0.14.2 — 2026-09-25 (published)

The unpublished candidate extends schema-13 one-shot wait classification with
`exact_input` for a source-bound, explicitly named root-user marker. Its
release predicate compares the complete later root message with the marker's
original bytes; ordinary continuation, a quoted marker, changed case or
surrounding whitespace do not release it. A separate generic pause is not
silently removed. This is an observable runtime repair within the unreleased
0.14.2 candidate, not a state-schema, Stop-protocol or Hook-event revision.
Changed runtime bytes require a fresh isolated installation and affected
native acceptance; earlier 0.14.2 runs retain their own digest.

The optional `commentary-source-binding/v1` proof extends derived commentary
rows and independently sealed review requests; core schema 13 and Stop 5.0.0
do not change. Every projection recomputes source bindings. Removing the trace
route, changing source identities, or losing an unambiguous input makes an old
binding unusable; no historical source is reconstructed. Changed runtime bytes
require a new runtime digest and fresh isolated installation evidence.
The same `commentary-source-binding/v1` proof can now carry bounded causal-hop
count and chain SHA-256 when official `previous_response_id` edges prove that a
prior progress message was consumed before a new question. The proof remains
derived and fail-closed; this unpublished 0.14.2 repair changes runtime bytes,
not the core state schema or Hook event set.

This compatible candidate changes instruction classification and feedback.
Its lossless lexical fragments are ephemeral derived views, not persisted
protocol fields: original prompt bytes, SHA-256 domains and UTF-8 source spans
remain authoritative. Schema 13 and existing Hook/Stop/delivery protocols are
unchanged. The independent derived `commentary-observation/v1` snapshot uses
`codex-transcript-item-completed/v1`; it is not a response-delivery record and
has no state migration or completion authority. Existing unknown delivery
stays unknown. New candidate
bytes require a fresh isolated HOME and do not replace consumed caches.

The completed 0.9 release work is recorded in the authoritative
[Context Guard 0.9 development plan](DEVELOPMENT_PLAN_0.9.md), linked to the
[protocol-authoritative completion design](PROTOCOL_AUTHORITATIVE_COMPLETION.md).

Context Guard uses pre-1.0 semantic versioning as a product-contract signal,
not as a measure of code volume.

## Candidate revisions

0.14.1 is a marketplace-metadata patch based on published
0.14.0. It adds a link to the existing Apache-2.0 license and changes the
product version; state and Hook protocols are unchanged. Its manifest bytes
require a new runtime-tree identity and separate installation evidence.


The 0.14.0 release advances private state to schema 13 and
Stop diagnostics to protocol 5.0.0. It retains schema-12 history without
promoting old generic actions, reply-derived waits, or prematurely closed
mixed requirements. New root/host events use a persisted append watermark;
the shared core v2 reference is identified by exact paths and SHA-256 values.
An immutable source commit identifies the implementation; downstream mirror
verification, a formal consumer pin, and release identity remain separate.

Keep compatible repairs within one unpublished candidate version until the
candidate converges. Each revision is identified by its full source commit
and runtime-tree digest, not by the version string alone. New runtime bytes
invalidate artifact-bound evidence and must use a fresh isolated HOME for
installation and native checks. Prior caches and evidence stay unchanged.
A published version remains immutable and requires a new version for runtime
changes. The consumed-version entries below describe historical candidates;
they do not require a patch increment for each future repair iteration.

## Historical version contracts

- `0.4.x` is the compatible correctness, security, Hook/API compatibility,
  test, and documentation line. It does not add a state schema, diagnostic
  interface, or cache-lifecycle guarantee.
- `0.5.0` establishes schema 4, classifier 1.0.0, bounded hash-only Stop
  diagnostics, and durable historical Hook cache archives with audited repair.
- `0.5.1` keeps schema 4 and the existing decision interface while applying
  classifier 1.0.1 ownership fixes, derived-state normalization, and a
  fail-closed same-version archive-adoption path.
- `0.5.x` contains compatible fixes inside those contracts. Installed cache
  bytes are immutable: a runtime byte change requires a new patch version.
- `0.6.0` is a protocol-first turn-control minor. Schema 5 adds a private,
  turn-bound disposition protocol with `continue`, `user_wait`,
  `external_wait`, `deferred`, and checkpoint-derived `complete`. It reuses
  `UserPromptSubmit`, `PostToolUse`, and `Stop`; it does not add a Hook event,
  matcher, or Codex payload field. Classifier 2.0.0 is diagnostic except for
  narrow whole-task completion and explicit user-persistence safeguards. The
  0.6.0 candidate was installed but never released: a real Code Mode raw-stdout
  run could not prove success from its bare private marker, so the version is
  consumed and its cache remains immutable.
- `0.6.1` is a compatible receipt patch. A successful private checkpoint or
  disposition precheck now prints a final standalone `Script completed` after
  its exact hash marker. The bare marker remains rejected, and structured
  failure, nonzero status, or hard failure text takes priority. Schema 5, Stop
  protocol 1.0.0, classifier 2.0.0, the four dispositions, Stop priority, and
  the eight-Hook wire are unchanged.
- `0.6.2` is a one-way-safety correction inside schema 5. Stop protocol 1.1.0
  keeps the four-value wire contract but makes legacy `continue` advisory;
  only verified whole-task completion and hash-verified explicit persistence
  can request a correction turn. Quote-aware, shell-tool-scoped intent parsing
  prevents documentation and pure-search text from being mistaken for private
  control execution. Classifier 2.0.0 and the eight-Hook wire remain unchanged.
  A real candidate installation consumed this version before the final manager
  lifecycle bytes were frozen; it remains immutable, untagged, and unreleased.
- `0.6.3` carries the same schema-5 runtime and Stop protocol 1.1.0 policy while
  hardening cache lifecycle transactions. Indexed live drift is repaired before
  unindexed versions are adopted, and legacy archive Git metadata is removed
  only when the trusted product manifest matches before and after cleanup.
- `0.6.x` contains compatible fixes inside schema 5 and the Stop 1.x protocol
  line.
  Installed cache bytes remain immutable: a runtime byte change requires a new
  patch version.
- `0.7.0` introduces schema 6 and Proof protocol 1.0.0. Deterministic
  verification contracts bind successful evidence to required subjects,
  surfaces, visual readbacks, and normalized scope sets. Hash-only multimodal
  asset contracts retain metadata and visual facts without persisting image
  bytes. Unsupported cases are visibly `legacy_fallback` and keep the 0.6.3
  checkpoint behavior. Stop protocol 1.1.0, classifier 2.0.0, and the eight-Hook
  wire remain unchanged.
- `0.7.1` keeps the 0.7.0 schema and protocol contracts unchanged and
  reconciles late transcript attachment metadata before the first tool
  evidence. Native fresh-task acceptance consumed 0.7.0 before exposing this
  defect, so its cache remains immutable.
- `0.7.2` hardens compatibility after a differential 0.6.3 versus 0.7.1
  audit. Private controls require execution of the current runtime; complete
  scope enforcement requires a prompt-derived expected count or exact object
  set; `PostToolUse` performs at most one transcript scan per pending prompt
  while compaction/resume remain forced retries; and recovery clipping reserves
  the completion rule. Schema 6, Proof protocol 1.0.0, Stop protocol 1.1.0,
  classifier 2.0.0, and the eight-Hook wire remain unchanged.
- `0.7.3` requires an affirmative mutation clause before enforcing visual
  result readback and gives an unambiguous prompt-explicit scope count
  precedence over attachment count. Denied or out-of-scope mutation wording
  remains inspection-only. The consumed 0.7.2 cache remains immutable; schema
  and all protocol versions are unchanged.
- `0.7.4` keeps schema 6, Proof protocol 1.0.0, and Stop protocol 1.1.0 while
  advancing the diagnostic classifier to 2.1.0. Whole-completion gating now
  requires a current-task assertion instead of treating object complements,
  hypotheticals, attributed quotations, or framed examples as the assistant's
  own completion claim. Remaining-action extraction also excludes negated
  topical mentions such as “configuration tutorial” from future assistant work.
- `0.7.5` keeps the 0.7.4 protocol and classifier versions while constraining
  negation to the latest explicit assistant-future segment. A denied action
  before “but I will ...” no longer hides the later authorized action, and
  action verbs such as “review documentation” remain actionable rather than
  being discarded as nominal topic mentions. The 0.7.4 cache remains immutable.
- `0.7.6` keeps the 0.7.5 protocol and Hook surface while advancing the
  diagnostic classifier to 2.2.0. Whole-completion gating recognizes plural and
  quantified claims and explicit first-person reporting, and ignores questions,
  trailing negations, attributed speech, and hypothetical completions. The Hook
  entry fails closed on Python older than 3.10. The 0.7.5 cache remains
  immutable.
- `0.7.7` keeps schema 6, Proof protocol 1.0.0, Stop protocol 1.1.0, and the
  eight-Hook wire while advancing classifier metadata to 2.2.1. Subject
  discovery rejects slash-delimited prose and URL path fragments, recognizes
  bounded `codex://threads/...` locators, and avoids inferring a UI surface from
  generic Chinese apply wording. A valid structured `view_image` image data URL
  is successful visual evidence while explicit failures remain authoritative.
  The consumed 0.7.6 cache remains immutable.
- `0.7.8` is a consumed compatibility candidate. It advanced the classifier to
  2.2.2 but was installed before the exact `Plan updated` receipt and required
  regression fixtures were complete. Its cache remains immutable.
- `0.7.9` completes the compatibility fixes and advances the classifier to
  2.3.0. Real `update_plan` string receipts can update the read-only plan
  mirror; Stop privacy uses bounded control-text categories without retaining
  sensitive values; and visual receipts accept legacy data-URL objects and
  desktop `input_image` content blocks. It adds no execution authority.
- `0.7.x` contains compatible fixes inside schema 6 and Proof protocol 1.x.
  Installed cache bytes remain immutable: a runtime-byte change requires a new
  patch version.
- `0.8.0` is the consumed intermediate schema-7 Phase 2 candidate. It was
  installed before its state-schema contract was complete and remains
  immutable.
- `0.8.1` is the first completed Phase 2 candidate. Schema 7 and execution
  protocol 1.0.0 add a dormant, canonical-hash-bound model for instruction
  sources, contracts, phases, gates, authorization candidates, drift, exact
  host coverage, ticket namespaces, unified-exec sessions, and delegated actor
  bindings. Schema 6 migrates without losing durable evidence; dormant schema
  7 can project back for rollback reading, while a non-dormant ledger refuses a
  lossy downgrade. No contract is activated and no authority is granted.
- `0.8.2` is a consumed intermediate Phase 3 package identity. Its installed
  bytes remain immutable; it was neither tagged nor released.
- `0.8.3` is the first completed Phase 3 release and the first release that can
  adopt reviewed project instructions and an optional Codex Plan binding. It
  keeps the source roles separate: the root
  user defines task and write authority; `AGENTS.md` and Skills define workflow;
  Codex Plan remains revisable; and tool, file, image, UI, or public readback
  provides facts rather than authority. The root-user-only `context-guard adopt
  <project-relative-json>` control accepts a bounded, hash-only deterministic
  contract. A changed Skill or plan marks the affected binding for review
  without modifying Codex Plan. Status, diagnosis, and recovery expose only
  bounded IDs, counts, states, and hashes. The release does not add
  `PreToolUse`, block tools, reserve tickets, commit, publish, or grant authority
  to uncovered surfaces.
- `0.8.4` keeps every 0.8.3 schema, protocol, classifier, and Hook contract
  unchanged while hardening installation and cache lifecycle. The marketplace
  is registered at a sanitized, manifest-verified staging copy instead of the
  immutable Git checkout; an existing checkout registration migrates only
  under managed `--apply`, while non-apply diagnosis remains read-only and
  actionable. Already-affected live caches are repaired from their trusted
  archives without overwriting consumed versions or deleting private state.
- `0.8.5` corrects commit-addressed consumer upgrades.
  Version 0.8.4 recognized only the current checkout or staging path, while a
  pinned consumer retains the previous commit path until migration. The new
  recognizer accepts only prior commit or staging roots under the managed
  Context Guard upstream directory with matching product repository identity;
  unrelated roots remain fail-closed. All schema, protocol, classifier, Hook,
  cache immutability, and private-state contracts are unchanged.
- `0.8.6` corrects the installed lifecycle smoke's direct runtime import. The
  smoke now suppresses bytecode inside its own process, so an invocation
  without an outer environment guard cannot write `__pycache__` or `.pyc` into
  an immutable installed plugin root. Runtime, schema, protocol, classifier,
  Hook, installer, marketplace, cache/archive, and private-state contracts are
  unchanged.
- `0.8.7` is a cache-lifecycle preservation patch. Native Windows 0.8.6
  exposed that Codex replaces the complete plugin cache root during an upgrade;
  product-only archive restoration therefore dropped a retained historical
  `.pyc` that was correctly excluded from product parity. The candidate keeps
  product archives product-only and instead preserves all-file differences in
  a separate SHA-256 transaction, restores them to the same historical live
  version after refresh, and recovers an interrupted transaction before a later
  apply. Read-only diagnosis never recovers or removes the transaction. Schema,
  protocols, classifier, Hook wire, runtime, and private-state contracts remain
  unchanged. Its exact candidate passed native Windows acceptance before the
  release commit was finalized.
- `0.8.8` selects a supported Hook interpreter instead of assuming that the
  first bare `python3` or `python` on `PATH` satisfies the documented Python
  3.10+ requirement. POSIX and Windows launchers probe bounded supported
  candidates by capability, preserve the Hook stdin/stdout contract, and fail
  closed with an actionable stderr message when no supported interpreter is
  available. Schema, protocols, classifier, and private-state contracts remain
  unchanged; the Hook command bytes and installed package identity advance.
- `0.8.9` is a consumed intermediate candidate. Classifier 2.3.1 recognizes
  canonical redaction placeholders and short human-readable quoted examples
  that cannot match Context Guard's URL-safe private token, and removes
  whitespace before token-shape comparison so padded or split token-shaped
  values, private directory/session/turn bindings, control invocations,
  internal markers, and serialized control structures remain fail-closed. It
  was installed into real homes before a release-blocking Hook-lifecycle
  defect was found; its installed cache bytes remain immutable and the version
  number stays consumed.
- `0.8.10` is a consumed intermediate candidate. It folded in the consumed
  0.8.9 classifier work and introduced the Hook command fallback: an observed
  macOS Codex CLI 0.149.0 host prunes historical versioned live caches when a
  fresh task starts and keeps only the current version, so an open task whose
  trusted `$PLUGIN_ROOT` tree disappears loses every later Hook invocation
  until a managed apply restores it from the trusted archive. Both command
  forms prefer the pinned plugin root, fall back to the newest surviving
  non-symlink Context Guard tree under the managed marketplace cache root
  (`CODEX_HOME` when set, otherwise `~/.codex`), and fail closed with an
  actionable reinstall hint. It was installed into a real home and exercised by
  a real task before a review found that its fallback version gate was looser
  than the documented strict-semver contract; its installed cache bytes remain
  immutable and the version number stays consumed.
- `0.8.11` is the 2026-08-27 Hook-lifecycle availability patch that folds in the
  consumed 0.8.9 and 0.8.10 work. Its fallback resolves the newest surviving
  strictly semver-named (exactly three dot-separated numeric components, no
  leading zeros), non-symlink Context Guard tree, with both command forms
  enforcing the same strict gate: POSIX requires exactly three canonical
  numeric components and rejects leading zeros, and Windows matches only
  `X.Y.Z` without leading zeros; a lone `0.0.0` tree is still a valid first
  candidate on both platforms. The fallback executes only trees materialized by
  the host from the sanitized marketplace source; it may run a newer runtime
  than the one a rescued task originally trusted, never mutates consumed
  caches, and leaves the hash-indexed archive as the only authority for
  restoring exact historical trees. Read-only installer diagnosis names host
  startup pruning and its restore action. Schema 7, Proof protocol 1.0.0,
  Stop protocol 1.1.0, Execution protocol 1.0.0, classifier 2.3.1,
  Python 3.10+, and the eight-Hook event set are unchanged; observable Hook
  command bytes and the installed package identity advance.
- `0.8.12` is the 2026-08-27 compatible Stop-classifier patch. Classifier 2.3.2
  recognizes a completion phrase inside a bounded quotation followed by a
  Chinese category label such as `类声明` or `这种表述` as meta-discussion rather
  than the assistant's own whole-task completion claim. Standalone quoted
  assertions and explicit first-person confirmations remain gated. Schema 7,
  Proof protocol 1.0.0, Stop protocol 1.1.0, Execution protocol 1.0.0, Python
  3.10+, and the eight-Hook event set are unchanged. The published 0.8.11 cache
  remains immutable.
- `0.9.0` is a consumed intermediate candidate. It introduced Stop protocol
  2.0.0 and passed native macOS acceptance, but native Windows source testing
  found that the incident-corpus tool and tests treated POSIX mode bits as a
  Windows privacy boundary. It was never published. Its installed caches remain
  immutable and are not repaired in place.
- `0.9.1` is a consumed intermediate candidate. It replaced the POSIX-mode
  assertion with a protected Windows ACL, passed native macOS acceptance, and
  then failed closed on native Windows because `Set-Acl` requested
  `SeSecurityPrivilege` from a standard user token. It was never published and
  its installed caches remain immutable.
- `0.9.2` is a consumed intermediate protocol-authority candidate. Stop protocol 2.0.0
  makes an authenticated full-coverage checkpoint the sole completion
  transition; classifier 2.3.2 remains diagnostic-only and cannot alter final
  outcome, pending state, or continuation count. Schema 7, Proof protocol
  1.0.0, Execution protocol 1.0.0, Python 3.10+, and the eight-Hook event set
  remain unchanged. Stop 1.1 in-flight controls are invalidated on load while
  durable requirements, evidence, proofs, and bounded decision history remain.
  The patch retains exact `0700`/`0600` incident-corpus permissions on POSIX and
  applies a protected, read-back-verified DACL on Windows through a native call
  that passes null owner, group, and SACL pointers.
- `0.9.3` is a consumed intermediate protocol-authority candidate. It keeps Stop
  protocol 2.0.0, schema 7, classifier 2.3.2, Proof and Execution protocols
  1.0.0, Python 3.10+, and the eight-Hook wire unchanged. Native Windows
  diagnosis confirmed that 0.9.2 wrote the exact protected three-entry DACL,
  but PowerShell's `.Access` adapter did not reliably enumerate the access-rule
  collection; the candidate validated the exact
  user/`SYSTEM`/Administrators FullControl contract through both
  `GetAccessRules` and `RawSecurityDescriptor`, including counts, allow-only
  qualifiers, inheritance flags, masks, unique principals, and protected-DACL
  state. It passed the Windows source gates and was installed, so its cache is
  immutable.
- `0.9.4` keeps Stop protocol 2.0.0, schema 7, classifier 2.3.2, Proof and
  Execution protocols 1.0.0, Python 3.10+, and the eight-Hook wire unchanged.
  It is the 2026-08-28 protocol-authoritative completion release.
  The consumed 0.9.3 candidate's first native Windows fresh-Hook run exposed a
  hook-transport defect: the runtime decoded stdin with the host ANSI code
  page, so on a legacy-code-page Windows host every non-ASCII prompt and reply
  byte was corrupted before journaling, the classifier could not observe
  completion wording, and invalid payload bytes crashed the hook instead of
  failing visibly. The release reads raw stdin bytes, decodes them as
  UTF-8 explicitly, rejects invalid bytes with a visible message, and adds
  subprocess regressions for byte-exact Chinese journaling, the UTF-8 Stop
  decision contract, and invalid-byte rejection. The consumed 0.9.3 cache
  remains immutable.
- `0.9.5` keeps the same public protocols, schema, classifier, Python floor,
  and eight-Hook wire. It automatically creates routine non-visual proof at
  checkpoint time, narrows UI wording detection, and binds task, file, and
  Windows-path evidence to the exact item read. Visual or otherwise
  non-deterministic checks still require explicit proof registration.
- `0.13.9` corrects English dependency token boundaries in root pauses and aligns the native continuity draft with the supported resume syntax. Genuine external waits still require external facts; existing persisted waits are not reclassified. Schema and public protocols are unchanged. Consumed 0.13.8 caches remain immutable.
- `0.13.8` supersedes the consumed, unpublished 0.13.7 diagnostic candidate. Codex CLI 0.153.4 clamps `SessionEnd` to three seconds. The POSIX and Windows launchers now route that always-stateful event directly to the core, avoiding a second Python process; the Windows launcher also handles failed optional interpreter probes and tries a working generic Python before WindowsApps aliases. A private opt-in Windows boundary trace records phase, duration and exit code, never Hook input. The managed installer can migrate a same-repository, sanitized prior staging root named after a previous checkout in the same isolated HOME. State schema, public protocols and Hook events remain unchanged. Fresh runtime/artifact evidence is required; old caches are not rewritten.
- `0.13.7` was a consumed, unpublished diagnostic candidate. It demonstrated that raising the declared Windows `SessionEnd` timeout to ten seconds was ineffective because Codex clamped it to three; the PowerShell Python probe could fail before state persistence. Its installed cache and failed host evidence remain untouched, not acceptance for 0.13.8.
- `0.13.6` superseded the unpublished 0.13.5 source candidate. Reply delivery used a whole-request bounded grammar; unknown tails stayed pending, while supported how-to topics did not become execution obligations. State schema, public protocols and Hook events remained unchanged. Its source and native results retain their original identity.
- `0.13.5` was an unpublished answer-delivery and continuation candidate. It preserved polite acceptance criteria and added bounded resume feedback, but review found that unrecognized execution tails could still close on delivery and some how-to topics remained pending. Version 0.13.6 supersedes that classification. Its source checks remain historical, not acceptance for the successor. Historical delivery reconstruction and old caches are unchanged.
- `0.13.4` is a consumed, unpublished source candidate that aligns the repository's HOL
  scanner action, validation-tool lock, and explicit registry-refresh path.
  It keeps the schema, protocols, activation rules, and Hook decision behavior of the
  published `0.13.3` release. It requires its own source and workflow evidence
  before any tag, Release, or registry readback can be claimed.
- `0.13.3` is the 2026-09-11 compatible release-scope patch. Release enforcement
  first identifies whether the action belongs to its scope; unreadable release
  state cannot block ordinary commits or single branch pushes. Publication,
  restricted compound calls and mutation runners retain fail-closed checks.
  Schema and protocols are unchanged. Published 0.13.2 caches stay immutable.
- `0.13.2` repairs answered-question recovery when unrelated waits remain.
  It evaluates answer closure from the current reply while keeping inherited
  waits and execution obligations open. Unresolved supersession hints retain
  history but defer conversational clarification to the executing agent; they
  do not force re-confirmation of clear authorization. Protocols and schema
  are unchanged.
  Both 0.13.0 and 0.13.1 were consumed without publication; their caches stay
  immutable. Version 0.13.2 is the published successor (2026-09-10).
- `0.13.1` is the unreleased successor to the consumed, unpublished 0.13.0
  candidate. It strictly validates delivery identities and canonical records,
  avoids default PreToolUse state writes and locks, and preserves explicit
  release posture through unreadable state with a content-free private latch.
  The nine Hook events and protocol versions introduced in 0.13.0 are unchanged.
  The 0.13.0 installed cache stays immutable; it was not tagged or published.
- `0.13.0` is an unreleased source candidate that moves responsibilities out
  of the default path. Standard and strict no longer execute business gates:
  ordinary edits, commits, pushes, tags, and publications are allowed silently
  without natural-language authorization prompts, and the edit-provenance
  chain (`observe_source_pre`/`observe_source_post`, `prepared_source`,
  `expected_commits`, authorization generations) is removed from the default
  path together with its helper code; whether an action is authorized is
  decided by the main executing agent from the conversation, repository
  rules, and host permissions. Private state advances to schema 12: schema 11
  is a full migration source and schemas 9 and 10 migrate chained through the
  schema-11 wait-condition rewrite; pre-0.13 natural-language authorization
  records are preserved with `participation: "historical"` and never block;
  old pending questions without trusted delivery facts are marked
  `delivery_unknown` ("historical answer-delivery uncertain") instead of
  being mechanically re-asked. Stop protocol 4.0.0 splits delivery and
  acceptance semantics: a delivered natural answer to a pure question closes
  the item as `answered` and never replays after compaction, execution
  obligations always need evidence, and unknown delivery states never
  fabricate completion. The canonical `response-delivery/v1` projection
  (session/turn ids, root work-unit id, associated requirement ids, event
  source, reply SHA-256 only, delivery status, resolution, digest, sequence,
  timestamp) is owned by `scripts/cg_delivery.py`. Execution protocol 3.0.0
  records that the core no longer executes business gates; the release
  adapter is explicit-only. Work-unit protocol 3.0.0 associates deliveries
  and obligations. Proof protocol 1.0.0, `action-ticket/v1`, and
  `release-readiness/v3` are wire-compatible and unchanged; classifier 3.3.0
  remains diagnostic. Tier-A exact one-shot `action-ticket/v1` enforcement
  survives only behind an explicitly adopted release execution contract or an
  explicit `context-guard release` declaration, and Observe records bounded
  would-results without blocking. Status output reports the loaded product
  version and every protocol version. Consumed caches remain immutable.
- `0.12.4` is the stabilization release dated 2026-09-09. It folds the
  earlier unreleased 0.12.2 and 0.12.3 stabilization candidates into a new
  patch identity. A normally trusted 0.12.2 trial exposed a push
  re-authorization parser defect; a normally trusted 0.12.3 trial then exposed
  a supersession false clarification when an operational
  `permission-boundary correction retry` phrase used the Chinese word `修正`
  without revising any requirement. Version 0.12.4 treats `修正` as a
  supersession verb when a requirement-like target appears before or after it,
  and keeps an explicit correction with no unique target on the fail-closed
  clarification path.
  The consumed 0.12.2 and 0.12.3 caches remain immutable and their evidence is
  not reused for changed runtime bytes. A statement that names
  the current candidate commit now binds that existing object; an explicit
  40-character SHA remains exact and mismatches fail closed. Private state
  advances to schema 11 with bounded typed wait-condition records
  (`condition_id`, owner work unit, kind, condition type, raise source,
  status, and release provenance). Schema 10 is a full migration source:
  each still-parked waiting unit deterministically derives one
  `migrated_unresolved` condition whose raise-source reference is
  restricted-nullable and whose release source stays empty until a real
  eligible root-user confirmation or bound external fact; external waits never
  become user-controlled through migration. Repeated migration never duplicates conditions,
  and no lossy schema-11 rewrite path exists. Unfinished tasks are
  continuous by default: supplements, corrections, progress questions, and
  same-task continuations retain the current work unit and its
  constraints, while only an explicit independent-task switch opens an
  auditable sibling root. Supersession parses the speech act first, so
  test specifications and product descriptions never revoke real
  requirements. Recovery, completion, and diagnostics share one
  current-scope projection with a projection-bound `recovery-page`
  paging entry requiring an explicit session ID. Source-clause and subject
  hashes distinguish waits; explicit session restrictions use separate
  requirement records with verified prompt spans. Registered child lifecycle
  facts can release only their uniquely bound end-of-child waits, without
  completing parent work. The nine-Hook wire, Stop protocol 3.0.0, classifier
  3.2.1, Proof protocol 1.0.0, Execution protocol 2.0.0, and the Python
  3.10+ floor are unchanged. Native platform, installed-lifecycle, real-host, CI and publication
  evidence retain their separate identities in the local acceptance record.
- `0.12.1` is the 2026-09-07 Skill and validation-workflow patch. Advanced completion,
  authorization, migration, and explicit controls move to conditional
  references. The current-work-unit completion boundary is made explicit in
  the instructions; Hook code, schema, and protocol versions are unchanged.
  Packaged Skill bytes change, so the new version must receive its own
  artifact/install evidence before publication. Clear push requests use unique
  task/repository targets without repeated confirmation; unresolved, conflicting
  or changed targets still require clarification. Consumed 0.12.0 caches remain
  immutable; source validation does not imply a normal-user installation.
- `0.12.0` is the 2026-09-06 behavior/protocol release. Schema 10 adds the
  explicit work-unit lifecycle (`active`, `completed`, `awaiting_user`,
  `awaiting_external`, `deferred`, `historical_unresolved`); old active
  parent chains are isolated as `historical_unresolved`, never silently
  passed or failed. Stop protocol 3.0.0 handles ordinary endings
  automatically, allows at most one visible Stop interruption per turn, and
  keeps default feedback anonymous and bounded to the current work unit.
  Enforcement profiles split authority: `standard` checks only current
  root-user semantic authorization, `strict` adds enforced proofs, `release`
  adds candidate/readiness/one-shot ticket facts behind an explicit adoption,
  `observe` records the identical decision without blocking, and `off` and
  inactive sessions gate nothing at all. The position-aware classifier 3.2.1
  resolves real executable positions and effects, and the Hook allow wire is
  the silent empty object: no persistent `statusMessage` and no private
  staging or proof receipts in the visible event stream. Under the official
  Codex matcher contract the `PreToolUse` matcher is shrunk to the gated tool
  surfaces (Bash, apply_patch with its Edit/Write aliases, all `mcp__` names,
  and bare mutation-method names) while `PostToolUse` keeps broad coverage. A
  model/agent-agnostic
  protocol layer (`cg_protocol`) is separated from the Codex Hook adapter
  (`cg_codex_adapter`). The nine-Hook wire and the Python floor are unchanged.
  The unreleased `0.11.1` maintenance line below is the independent base of
  this release. Release identity and publication readback are separate
  evidence in the [local acceptance record](LOCAL_ACCEPTANCE.md); normal
  user-runtime installation remains independent.
- `0.11.1` is an independent unreleased maintenance candidate. It recognizes
  the exact historical fixed-name managed marketplace staging directory only
  when its manifest still binds to this repository, then migrates
  registration to the current commit-addressed staging copy. It serializes
  session-state writes through an in-process lock, corrects B-tier target
  parsing, and accepts current publication readiness `v3` in
  `action-ticket/v1` while retaining an exact legacy `v2` allowlist and
  rejecting unknown readiness versions. Schema 9, all public protocol
  identifiers, the nine-Hook wire, and the Python floor are unchanged.
- `0.11.0` is the 2026-09-03 execution-authority release. It advances private
  state to schema 9, Stop protocol to 2.1.0, and Execution protocol to 2.0.0.
  The ninth Hook, `PreToolUse`, enforces exact one-shot action tickets for
  A-tier publication identity mutations and exact current root-user authority
  for B-tier remote mutations. Append-only work units scope completion and
  cleanup transitions, while schema 7 and schema 8 remain read-only migration
  inputs. Runtime baseline `ea73bed` passed independent macOS and Windows
  isolated installation, source/install parity, lifecycle, ticket, and
  fresh-task Hook acceptance. The Windows evidence has authorized
  remote-reported provenance; release identities and public readback remain
  separately recorded publication facts.
- `0.10.0` advances private state to schema 8 and the diagnostic classifier to
  2.4.0. It derives the required operation, subject, and requested surface from
  non-negated clauses, then rejects evidence for a different operation or
  adapter manifest. Ambiguous operations remain pending and can be cleared
  without deleting requirements or evidence. Schema 7 remains a read-only
  compatible input; the public protocols, Python floor, and eight-Hook wire are
  unchanged.

The project may declare 1.0 only after the public Hook, state, diagnostics,
installer, recovery, compatibility, and deprecation policies are stable;
schema migration and historical-cache recovery have native acceptance on every
supported platform; Stop benchmarks and privacy thresholds have operational
evidence across at least two minor series; this public repository is the sole
implementation upstream and downstream consumers pin immutable public commits;
and rollback behavior lets already-open tasks finish safely.

The `0.9.x` release line implements
[Protocol-authoritative completion](PROTOCOL_AUTHORITATIVE_COMPLETION.md): only
an authenticated full-coverage checkpoint may transition a task to complete,
while natural-language classification is diagnostic-only. Publication is
gated on accepted native and adversarial evidence for the exact source.

Proof protocol 1.0.0 guarantees only the deterministic obligations displayed
for an `enforced` item. It does not claim arbitrary pixel understanding,
official-source validity, or semantic completeness for `legacy_fallback` items.

### 0.12.4 supplemental Stop-subject repair

CG122-08 unifies ordinary Stop completion interpretation across diagnostics,
waiting and evidence selection. A child task or local phase ending does not
assert that the current unit passed acceptance. Only affirmative current-unit
whole completion enters proof checks; unrelated waiting cannot bypass them.
The bounded interpreter preserves unknown subjects as non-completing and
exposes its unsupported interpretation as `legacy_fallback`. No Hook payload,
state schema beyond the candidate's schema 11, or public protocol is added.
The runtime bytes change, so earlier P1 source and artifact evidence cannot
stand for this later candidate; the later macOS/Windows portable acceptance and separately reviewed six-gate real-host composites are recorded in [local acceptance](LOCAL_ACCEPTANCE.md).

### 0.12.4 supplemental commit-chain repair

Schema 11 adds a bounded per-unit source-observation context: paired pending
operations, consumed identity hashes, attributable edit objects and exact push
target facts. Prepared source retains its affirmative root file ceiling and digest, plus a preparation mode separating ready-at-authorization content from work that still requires verified edits. Exclusions and reference-only objects do not enter that ceiling; edit observations carry bounded authorization-generation references. These
records never grant root authority. Existing schema-10 projections without this
provenance cannot manufacture attributable edits during migration. Git path
identity remains exact; unsupported bytes and non-unique input mappings fail
closed. The observed Bash command-Hook mapping now has bounded macOS evidence; other host shapes and Windows remain separate from that result.

An early 0.12.2 candidate wrote the same schema number with the four original
source-observation fields before the bounded `decisions` list existed. That
exact predecessor shape remains a read-compatible input: the runtime verifies
its content hash and every retained observation first, then adds an empty
decision list in memory. It does not accept extra keys or relax path, object,
hash, generation, or target validation. Current writes always include the
decision list. Direct push enforcement selects one authorization generation
once and uses that same result for the returned Hook decision and private
ledger record.

The final native-gate repair distinguishes a commit noun in “push the current
candidate commit” from an instruction to create a new commit. Authorization
adoption reads the live repository identity and HEAD for the new root prompt;
when that prompt names a full Git SHA, the target retains the named SHA instead
of silently replacing it with the checkout snapshot. The same SHA passes only
for the matching repository/ref/remote/current HEAD. This changes runtime
bytes without changing schema 11 or any public protocol.

### 0.12.4 private host-shape probe

The repository validation tools include an owner-private command-Hook stdin
probe for normally trusted real-host runs. It records bounded exact bytes,
measures the installed runtime tree, verifies the documented PreToolUse and
PostToolUse correlation fields, and emits only a non-authoritative structural
report. The probe lives under `tools/validation/` and changes no installed
Hook, runtime tree, state schema, or public protocol, so it does not consume a
new plugin version by itself. The later validation-tools candidate adds reviewed raw-to-gate mappings and a composite validator. The accepted macOS and Windows composites each cover all six `host_behavior` gates for the original runtime, while preserving their original child sessions, raw evidence and tool identities. Windows current-tool portable acceptance separately passes. The Windows composite preserves R3 historical executable-evidence limits; version compatibility does not establish shared executable bytes. Tooling and documentation changes create a different full-source identity and do not establish new full-source install parity or authorize overwriting a consumed cache.
# 0.14.0 source candidate (unreleased)

This heading describes the earlier source candidate, before the 0.14.0 release.

Private schema 13 and Stop 5.0.0 identify the provisional shared-core v2
projection and source-bound continuation diagnosis. The runtime keeps the
execution/work-unit 3.0.0 and proof 1.0.0 contracts. Schema-12 state is read
with its original journal, certificates and delivery identities. An old mixed
`answered` item whose full text or enforced proof does not support answer-only
closure becomes `legacy_review` for current certification; old assistant-text
waits remain historical and do not register an external operation. Repeated
migration is idempotent. An old runtime cannot read schema 13; rollback needs
the preserved schema-12 state snapshot. This candidate is not an installed
cache, tag or release.
