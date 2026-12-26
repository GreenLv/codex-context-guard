# Architecture

Sections labeled with a version and “candidate” retain the design and evidence
boundary of that candidate. Later releases may include the same implementation;
see [versioning](VERSIONING.md) and [compatibility](COMPATIBILITY.md) for the
released behavior and upgrade boundaries.

## 0.19.2 — 2026-12-26

The upgrade helpers run from the tagged checkout. They inspect the local Desktop process before switching the marketplace entry. The installed nine Hooks and their completion checks keep the behavior of 0.19.1.

## 0.19.1 — 2026-12-25

When a reply says a check will run after an operation finishes, the Stop
interpreter uses the words around the completion phrase to identify the
condition. An explicit status for an external transfer can describe that
operation while the current work remains open. Each claim is assessed on
its own, so a wait sentence cannot hide a separate whole-task completion
claim. The existing completion checks still apply to that claim. This
changes reply interpretation and introduces no new persisted fields.

## 0.19.0

Prompt intake runs under the session lock. After publishing immutable
records and required bindings, the writer stages the derived state, saves
the committed state and removes the transaction. A later writer checks
the base, prompt catalog, session, state hash and source dependencies.
It can finish one verified successor or discard an already committed
duplicate. An unexplained gap blocks certification and retention cleanup.
Read-only diagnostics never commit a pending transaction.

A file read establishes an observation. For a supported edit, completion
also requires the corresponding effect and a matching current readback.
A changed target during Stop rolls back business writes. Active proof and
staged checkpoint references survive rotation of the 200 recent unreferenced
observations. Recovery reuses an event-local evaluation context, checks its
sources again before returning, and persists no cache across events.

When two items come from the same prompt, the evaluator can reuse a
selection that found no unique action for the same category and execution
kind. This requires the verified source and a unique item in the current
phase. A child with its own source span is evaluated separately. Looking
up a canceled action for diagnosis extends only that lookup's scope.
Recovery displays the outstanding proofs from the same view as the item
statuses.

Each action category can use the same lossless instruction fragments for
one source string. Character and UTF-8 byte positions still refer to the
original text. The event budget covers retained search inputs, including
masked strings whose full parse did not fit. Recovery counts distinct
identifiers in the rows that survived clipping.

An informational request must match the complete grammar. Checking a
required prefix or suffix first avoids compiling unrelated topic patterns.
The legacy statement parser loads only on explicit calls to its compatibility
API. It does not grant permission or run on the ordinary Hook path.

Windows reuses the native function declarations and descriptor layout.
Each permission check still reads the current user and the object's access
rules. No handle, identity or permission decision is shared.

Only supported shell and patch calls with textual results need transcript
corroboration. The reader checks a stable snapshot, keeps a single matching
terminal event and refuses duplicates. The total limit is 64 MiB. An
ordinary row is limited to 1 MiB. A larger row up to 32 MiB can be skipped
only when strict parsing rules it out as a candidate. The cooperative two
second budget is checked between rows and before returning the result.

## Optional commentary source binding (0.14.2 candidate)

The host-selected transcript remains the completed-message source. With the
host's `CODEX_ROLLOUT_TRACE_ROOT` set, the read-only collector discovers exactly
one official trace bundle for that session and validates its manifest, complete
event sequence, request/response payloads and stable file identities. It accepts
no caller-provided root ID, edge list or success flag. Independent review runs
after source binding and judges completeness only; it cannot repair a missing edge.

The supported domain is deliberately narrow: exactly one immutable human root
and completed native user input have the same full text, the latter has a client
ID, and a concrete inference request includes that exact user input with a
completed response containing the same commentary ID and bytes. Distinct main
and question roots can therefore share a turn. Repeated identical user text,
multiple possible questions for an answer, missing client IDs, incremental
ancestor-only input or multiple resumed trace bundles stay unknown. The host
does not carry client ID into inference input; full candidate uniqueness is a
limited exact-content join, not a general identity edge or a nearest-root rule.
Unbound commentary keeps its questions unknown unless an explicit input lineage
excludes it. A full-history request must contain the exact earlier response
before the new question and preserve the earlier request as an exact prefix.
For incremental history, each `previous_response_id` must resolve to one
completed response in the same session and turn, with a single causal child;
the exact earlier message must occur once on that chain before the question.
Branches, duplicate or missing responses, failed attempts and a question already
present in an ancestor request cannot exclude a possible correction. This
supports ordinary main-task progress before a side question without using
notification order or clocks. Root catalogs are checked against all immutable
prompt files before and after observation; truncation cannot manufacture uniqueness.

The collector rereads both sources and their hashes. It bounds roots and
messages at 64 each, transcript answer text at 2 MiB, trace snapshots at 64 MiB,
and aggregate matching work at 128 MiB of candidate payload bytes. Overflow
stays unknown. No model is called and no core completion or authorization is
written. Synthetic same-turn replay does not establish native host acceptance.

## Independent answer review (0.14.2 candidate)

The explicit `review-answer` command reconstructs a question's exact UTF-8
span and authenticated root/message sources, then starts one fresh independent
Codex exec process. Hooks never call a model. A pinned executable, separate
reviewer thread, successful structured output and a collector-owned local MAC
bind each private capture. User/model supplied hashes or `trusted: true` are
not accepted receipts. The MAC protects local capture integrity; it is not a
security boundary against the same OS account. Semantic conclusions remain
fallible reviewer judgments, never Host facts.

`answer-review/v2` is an independent private ledger, not a core-state migration.
The commentary source binder uses the same reviewable-question catalog as the
independent reviewer. A direct compound information request can therefore bind
its real answer without becoming automatically deliverable or closing adjacent
execution work. Described examples are excluded from review; mixed execution
requests are excluded from whole-root review unless an explicit source span
identifies the question.
Current scope replays it against current source on every read. Only a complete,
information-only judgment removes the matching pending information item from
the current answer projection. It does not mutate the requirement, work unit,
proof, prohibition, execution state or wait. Partial/promise/unknown remain
open. Exact supersession graphs retain history; conflicting leaves, missing
parents, revoked/changed authority, changed source and corrupt captures cannot
supply complete. New questions have distinct identities. Message occurrence
order is retained, not normalized by ID. Old states without this ledger stay
unchanged. A fresh isolated HOME is required for any installation of these new
candidate bytes.

An isolated native reviewer passes the validated plugin session directory and
Host HOME explicitly through source selection, current-scope projection,
barrier release and cold replay. The selected session ID must match the
directory leaf; a wrong directory or Host transcript root stays unknown rather
than falling back to the harness process's HOME.

The executable adapter has only synthetic protocol validation so far; actual
model and native platform acceptance remain pending. Unsupported question
boundaries or ambiguous root/turn association remain unknown. No claim of
complete natural-language coverage follows from this interface.


## 0.14.2 source candidate — instruction and feedback views

The lexical instruction view partitions unchanged source into instruction and
opaque object fragments. Every fragment has character and UTF-8 byte offsets;
only action classification consumes the masked view. Source hashes, governed
command checks and locator verification continue to consume original text.
The bounded `run test_*.py` shorthand requires an actual run instruction; a
path keyword alone is not an action. Unsupported locators remain unsupported
by evidence verification even when their action-like names are correctly data.

Recovery, status details and Stop consume current source/Host predicate
projections. Observed results do not mutate completion, proof, wait, child or
delivery state. Unknown source/capability cannot establish either successful
work or unperformed work. Recovery selects whole rows under its budget and
retains a session-bound paging command for omitted conditions.

The authoritative continuation plan for the 0.9 protocol transition is
[Context Guard 0.9 development plan](DEVELOPMENT_PLAN_0.9.md); its protocol
rationale is [Protocol-authoritative completion](PROTOCOL_AUTHORITATIVE_COMPLETION.md).
That 0.9 transition shipped in the 0.9.x line; the published `0.12.0`
release advances the same model with enforcement profiles, an
explicit work-unit lifecycle (schema 10), Stop protocol 3.0.0, and silent
success paths. Sections marked *0.12 release* describe behavior introduced in
0.12.0; unmarked sections describe the published releases that preceded it.
Version `0.13.2` (schema 12, Stop protocol 4.0.0,
Execution and Work-unit protocols 3.0.0) moves execution-approval
responsibility out of the default path; sections marked *0.13 candidate*
describe that candidate.

Context Guard is a correctness sidecar for Codex. It observes lifecycle events,
maintains private local task state, compiles a bounded recovery packet, and
gates completion claims against successful, contract-compatible evidence. It does not replace or
control Codex-native orchestration.

## Event-scoped Stop evaluation reuse

One Stop event evaluates through a single private, explicitly passed
`EvaluationContext` whose lifetime is one stable state phase.

- **Content-keyed lexical layer.** Fragments and both position-preserving
  instruction views are computed once per distinct source text. Keys are the
  unchanged original strings; no whitespace folding, case folding,
  normalization or path canonicalization happens before caching, and a
  changed source can never reuse a previous parse.
- **Phase-bound state projections.** The scope projection, the verified
  prompt-record set (one read per prompt per phase), the root/item index,
  disk-record catalogs and the control-catalog projection are memoized for
  the current phase only. Every state-mutating Stop boundary — delivery
  recording, checkpoint application, unit closure, visible-correction
  accounting, proof derivation, ordinary-result retirement — calls
  `new_phase`, which drops all state-bound memos. Lexical entries survive
  phase changes because they are addressed by content.
- **Not memoized.** A full action basis that performed a strict symlink
  resolution keeps its original freshness check and is never cached; final
  allow/block results, budget/scope/private-control/integrity checks and any
  filesystem, Git, Host or review-sidecar read stay on their existing paths.
- **Consumption-time source recheck.** Before an allowed decision is
  committed, every root record the event consumed is read and compared once
  more. A record that changed, vanished or lost its integrity binding turns
  the commit into `fail_closed_integrity`
  (`consumed_source_changed_before_commit`) instead of saving a completion
  built from stale bytes.
- **Failure strategy.** Memo exhaustion falls back to direct computation;
  nothing is truncated, dropped or fabricated. Nothing is written to product
  state, and no evaluation memo crosses events.

## Session ownership and bounded storage (since 0.15.0)

New sessions use `sessions-v2`. Every stateful writer acquires the same
kernel lifecycle lock under `sessions-v2/.locks`, outside the session subtree.
First directory creation then takes a casefolded admission lock under
`.locks/.identity`, checks for case-only siblings, and creates the directory
before releasing admission. Lifecycle always precedes admission; both share the
caller deadline. Existing directories use the unchanged lifecycle lock alone.
Descriptor/path identity, nonzero object identity and private-permission checks
remain mandatory. No elapsed lock age authorizes displacing a writer.

Version 0.17.0 restores opt-in retention maintenance; 0.17.2 makes it
automatic by default. Installation and upgrades do not register a scheduler
and do not adopt a policy until the first detached maintenance child runs
(a compare-and-set adoption under the maintenance lock: a disable landing
first always wins). `cleanup` previews by default; an explicit apply
requires the effective policy to authorize it, refuses under the durable
opt-out, and re-verifies each selected object's identity, state and lifecycle lock. Eligible
objects first move into recoverable quarantine. Separate restore and purge
intents preserve interrupted operations; a purged name retains a bounded
anti-resurrection tombstone. Purge binds a quarantined object by its file
identity and by the creation time recorded at quarantine, so a replacement
directory that reuses a freed inode is refused rather than removed.
Creation time is the only reliable object identity — the user-approved
capability boundary: a path, a reusable `(dev, ino)`, a change time, or a
path/kind/size inventory, alone or combined, never becomes new deletion
authority, and an identity that is already mismatched is never rescued by
resampling whatever now occupies the name. The binding is ownership
provenance across the whole chain: adjudication protects any object whose
creation time cannot be read (`identity_unverifiable`); the selection
manifest and the apply path carry and re-verify the selection-time
creation identity before the intent and the rename; the quarantined
commit and the `planned` recovery promote only an object whose bound
creation time still matches — a structural digest rescues nothing, and no
stamp is ever sampled from the current occupant of a name. The final
check immediately before and after every move — quarantine, restore, the
purge intent and partial-removal progress — re-reads that creation
identity after the intent is durable: an unreadable or changed identity
stops the move (an unexecuted quarantine intent is rolled back), and a
check that fails after a move never commits, never reports `restored`
and never retires the record, while its compensating move never
overwrites another object. Records bound
to a change time or to nothing (earlier candidates) are retained and
skipped: purge counts them under `purge_identity_unverifiable`, restore
and the transparent official reader refuse them explicitly, and the
record keeps protecting the object and its name. A partial removal counts
only when this attempt itself removed entries of the verified object and
the name still provably holds it; a refused, unknown,
budget-expired-without-removal or otherwise unexecuted result never
becomes "partially removed by me". The creation-time binding is invariant
under removals, so budget-cut removals, crashes and restarts resume
without any re-sampling. Filesystems without creation times keep their
data and lose only automatic cleanup; capable platforms keep the full
quarantine, restore and purge lifecycle. SessionEnd saves current
state and recovery, then dispatches at most one bounded, deduplicated,
detached maintenance child per minimum interval; the hook itself never
scans, deletes, registers or waits for maintenance, and every trigger
failure degrades to a recorded skip.

An adopted root records content-free discovery hints in private journals,
snapshots and generation state; snapshots are LF-separated bytes on every
platform. Independent maintenance processes use durable
window cursors to advance registered work. Within capacity, repeated runs
discover unregistered names; when a complete names-only discovery scan cannot
fit the remaining invocation budget, the report says `capacity_exceeded` with
backlog and never reports completion. Registered work continues. Failure to
save discovery progress stops the command with an error rather than reporting
a successful attempt. After a successful session state write, the writer still
attempts to retire its own old partial marker under the lifecycle lock.
See [session storage](SESSION_STORAGE.md) for policy, capacity and upgrade
boundaries; source behavior does not establish native scheduler acceptance.

Legacy `sessions` remain read-only to this runtime. There is no migration or
legacy cleanup: continue an existing task with its original loaded runtime.
`ended_at` is not an irreversible terminal state in legacy runtimes. A missing
session query must not create a directory or lock. Ordinary tool execution
remains approval-free; unverifiable completion and adopted release evidence
remain fail-closed. See [compatibility](COMPATIBILITY.md).

Event-local memo admission is capped at 8 MiB in aggregate, with a separate
32 MiB projection cap. Keys, containers and retained snapshots count toward
their budget; unknown graph sizes decline admission before copying. Rejected
entries use the uncached evaluation path without changing its decision or
source-consumption tracking. See [storage inventory](EVALUATION_STORAGE_NEXT.md).

## Responsibility boundary

Since 0.14.0, the runtime records schema-13 append sequence
numbers for root prompts and observed host calls/results. Stop 5.0.0 projects
only current, source-bound work through the shared core v2 reference; wall
clock timestamps and reply wording cannot backfill an earlier Stop. A mixed
root retains its whole requirement while independently deliverable information
spans carry UTF-8 source offsets and can close on a trusted final reply.
Unknown and execution spans remain pending. A combined edit and test has
separate required children: a structured patch with changed file readback
supports the edit, while an attributable test result supports the test.
For a uniquely sourced repository, a later commit and push use the same
current work unit and require commit parent/tree/branch and remote-ref
readbacks. One shell exit cannot substitute for these separate effects,
an explicit proof contract, or a host Goal completion. The
ordinary business tool remains under Codex host control. Root-imposed external
dependencies and registered external operations have distinct provenance;
assistant reply text alone creates neither.

Direct user persistence, pause, resume, and cancellation are bound at their
root event to the then-current ordinary execution catalog. An information
question does not replace that scope, and later requirements do not inherit
an earlier persistence demand. A trusted replacement closes the old item's
effective interval without erasing its historical control. Required test
children are related to a repair only by the original root decomposition:
the same sourced object or an object-free test joined to that repair. A later
control cannot create this parent relation. Repeated pause remains paused;
resume lifts a pause prospectively but does not revive a canceled item.
A short resume can lift a general pause, but does not establish that a
specified input has arrived or a particular confirmation has been given.
An explicit exact-marker condition keeps the marker's original bytes and
releases only when a later root message equals that marker byte for byte.
An adjacent general pause remains a separate wait unless its target is
independently tied to the exact condition. A future observation clause stays
open until its own evidence arrives.
The original wait condition remains source-bound across recovery; matching
root input or an explicit change to that condition affects only later state.
Completion still has separate explicit-proof, Goal, and release checks.
The private prompt-unit companion fixes a root's work-unit choice at receipt.
Control projection checks every original root in that unit, including a root
whose requirement row was later removed from mutable state. A replacement
link is replayed against its successor root's original words and the prior
unit inventory; arrival order alone never supplies replacement intent. If
these source records are missing, recovery preserves the original prompt as
untrusted work rather than certifying a smaller catalog.

Codex CLI may report an ordinary Bash or apply_patch result to PostToolUse as
unstructured text. The 0.14.0 adapter uses a bounded, session-bound Host
transcript terminal item only when it is already present during that Post
observation and matches the call, turn, command or single changed target, and
cwd. A failed Bash command also uses PostToolUse, so the event name or output
text cannot prove success. The adapter keeps missing or conflicting Host
status unknown; a later transcript append does not revise an earlier Stop.
Supported single-suite pytest, one-file patch and exact cat readback remain
separate facts, and current file bytes must corroborate a cat result. Arbitrary
npm or Python command output does not become a test or readback fact.
An ordinary test input path alone does not derive an artifact-content proof;
an independent request to read that file still does. The shared projection
distinguishes a trustworthy terminal test run from a passing test. A current
final report must match that same Host result. A fully sourced ordinary
edit/readback/report or run/report closure persists its bounded Host and
delivery references so resume does not restore a completed business item.
Enforced proof, Goal, and adopted release contracts retain their own gates.

SessionEnd uses the lightweight Hook entry and loads the
stateful core in that same Python process. A fresh monotonic anchor precedes
stdin parsing and the heavy import; the core does not reset it after loading
or locking. Current state and recovery remain mandatory. Retention maintenance
runs separately: after persistence the trigger decision plus one detached
spawn must fit the remaining budget, and no scan or deletion runs in the
hook process. The current-session lock
budget remains bounded; mandatory writes and synchronous filesystem calls are
not preemptible. The complete installed command must separately pass the
three-second native gate; this Python anchor does not measure prior shell or
interpreter startup.

The earlier 0.13.8 source candidate retained the 0.13.6 reply delivery behavior
and invoked the core directly for SessionEnd to avoid the then-separate
router child process. Its Windows launcher also treated broken interpreter
probes as negative and continued to a supported Python.
The 0.13.6 source candidate extends reply delivery to imperative explanations
such as "explain this repository". The complete request must match a bounded reply-only grammar; execution, normative acceptance and unrecognized wording retain their obligations. How-to operations and their topics are parsed together, without a second operation-keyword veto. This deliberately limits automatic closure to supported wording rather than claiming arbitrary semantic classification. A supported how-to answer may contain complete imperative tutorial steps; delivery distinguishes those from an assistant promise without changing the general Stop action classifier. Existing historical delivery records are not reinterpreted.
A direct execution-resume request uses the existing one-correction budget only
when the reply still identifies authorized assistant work. This does not change
default tool access, release enforcement, Codex compaction or host permissions.

| Concern | Codex owns | Context Guard owns | Context Guard does not do |
| --- | --- | --- | --- |
| Conversation | transcript and compaction | pre-compact correctness snapshot and bounded recovery | copy the full transcript or rewrite the compact prompt |
| Planning | Plan mode and `update_plan` lifecycle | latest successful plan mirror as a read-only index | maintain a second editable plan |
| Goals | Goal lifecycle and UI | completion evidence for guarded task requirements | create, pause, or modify Goals |
| Memory | cross-task recall | task-local authoritative ledger | treat memory as requirement authority |
| Agents | spawning, messaging, waiting, permissions | delegated provenance and bounded result envelope | implement a scheduler, mailbox, or task lock |
| Worktrees | isolated file changes and Git state | bounded artifact/command evidence | synchronize or merge worktrees |
| Hooks | lifecycle event execution and trust | local state and completion policy | claim Hooks are a complete security boundary |

## End-to-end lifecycle

```mermaid
sequenceDiagram
    actor User
    participant Codex as Codex native runtime
    participant Hooks as Context Guard Hooks
    participant Ledger as Private ledger (PLUGIN_DATA)

    User->>Codex: Requirements, constraints, and revisions
    Codex->>Hooks: UserPromptSubmit
    Hooks->>Ledger: Journal prompt and update stable requirement IDs

    Codex->>Hooks: PostToolUse
    Hooks->>Ledger: Record evidence or authorize a verified private stage request

    Codex->>Hooks: PreCompact
    Hooks->>Ledger: Verify integrity and write recovery snapshot
    Codex->>Codex: Native context compaction
    Codex->>Hooks: SessionStart (compact or resume)
    Hooks-->>Codex: Bounded recovery packet as additional context

    Codex->>Hooks: Stop at the turn boundary
    Hooks->>Ledger: Resolve integrity, checkpoint, completion, persistence, then safe terminal yield
    alt Verified checkpoint
        Hooks-->>Codex: Derive complete and allow normal completion
    else Completion or explicit-persistence gate
        Hooks-->>Codex: Continue at most twice or report the blocker
    else Wait, deferred, or default yield
        Hooks-->>Codex: Yield with pending requirements preserved
    end
```

The arrows describe lifecycle observation and bounded context injection. Codex,
not Context Guard, performs compaction, controls the task lifecycle, and runs
tools or subagents. The private ledger never becomes a second transcript or
editable plan.

## Enforcement profiles (0.12 release)

The profiles were introduced in 0.12.0; 0.13.2
changes what the default profiles enforce, and the rows below state the
current candidate behavior.

`PreToolUse` and Stop behavior follow the active enforcement profile. Skill
text, repository instructions, plugin installation, or file presence can
suggest a profile but never enable one implicitly.

| Profile | How it becomes active | What it enforces | What it does not do |
| --- | --- | --- | --- |
| `standard` (default) | Skill selected normally or `context-guard on` | recovery, task-state continuity, current-work-unit completion truthfulness, and answer-delivery tracking; ordinary tool calls allow silently with no state writes, locks, recovery or Git subprocesses | no execution approvals and no repeated authorization asks; no release readiness, candidate closure, or ticket requirements |
| `strict` | the user explicitly asks for strict evidence protection | `standard` plus enforced proofs for the current work unit | never implies the release profile or any Git gating |
| `release` | the user explicitly adopts a release execution contract or makes an explicit `context-guard release` declaration | `standard` plus candidate-closure, publication-readiness, and one-shot `action-ticket/v1` facts through the versioned release adapter | never treats a tag, Release, or package publish as authorized by itself |
| `observe` | maintainer or canary configuration | computes the identical would-be decision and records bounded diagnostics | never blocks; not for real high-risk publication |
| `off` / inactive | `context-guard off`, or no activation | prompt journaling only | no action or completion gating; corrupt private state cannot deny ordinary tools |

Version 0.13.3 checks release scope before private-state access
in dispatch, direct handling and error fallback. Ordinary commits and single
branch pushes return silently even if an active release ledger is unreadable.
Publication, mutation runners and restricted compound calls retain their
existing release checks. Observe records these release-scoped decisions; ordinary
commits and single pushes also skip its diagnostic state writes. This does not
retire or repair the active contract.

A denied action shows one bounded, actionable reason. An allowed action
returns the plain empty object with no text.

## Model- and agent-agnostic baseline (0.12 release)

0.12 does not assume that the model or agent host brings reliable long-context
protection or recovery of its own. Context Guard provides the recovery side of
the loop locally and deterministically — requirement recovery, work-unit
lifecycle, evidence binding, and completion verification — regardless of
which model or agent runtime consumes it. Under the 0.13 candidate, deciding
whether an action is authorized is not part of that loop: it belongs to the
user, the executing agent, and host permissions.

Protocol semantics are separated from platform adapters:

- `scripts/cg_protocol.py` defines the model-agnostic event and record
  vocabulary: normalized sessions, tool calls, tool results, prompts, and
  lifecycle events.
- `scripts/cg_codex_adapter.py` owns the Codex-specific payload translation
  and is the only router-layer module that knows Codex wire names.
- The production router (`scripts/cg_hook.py`) consumes that adapter pair on
  the PreToolUse fast path. The heavy core still consumes the original Codex
  wire JSON directly for wire compatibility; routing the full core through
  the adapter is a later-phase target and is not current behavior.

Three named baselines are preserved for cross-product alignment with DSH
Completion Guard:

1. **requirement recovery** — authoritative requirements, acceptance items,
   and corrections survive compaction and resume without relying on
   conversational summaries;
2. **wrong completion** — a reply claiming whole-task completion while a
   deterministic obligation of the current work unit is unmet is stopped,
   with at most one visible correction per turn;
3. **wrong evidence binding** — evidence that does not match the required
   operation, subject, surface, scope, or adapter identity cannot close an
   item; identity comes only from bounded structured fields, and the same
   canonical input always yields the same matching result.

Alignment covers the failure families and their deterministic constraints,
not shared code. Context Guard does not guarantee arbitrary semantic
correctness: it enforces only the deterministic obligations it can express,
and it does not replace Codex's permission system, an explicitly adopted release execution
contract, human review, or platform readbacks.

## Source authority in an adopted 0.8.3 contract

Version 0.8.3 records instruction and evidence sources without treating the
last text seen as the winner. Their roles follow this order:

| Source | Role |
| --- | --- |
| System, sandbox, platform permissions, and Hook trust | Hard boundaries that lower sources cannot override. |
| Root-user instructions | Define the task, write authority, prohibitions, and later revisions. |
| Adopted repository `AGENTS.md` and Skills | Define workflow and safety constraints, but cannot expand user authority. |
| Codex Plan | Provides revisable execution steps; its mirror and optional binding are read-only. |
| Tool, file, image, UI, and public-readback evidence | Establishes current facts, but cannot create user authority. |

For example, a publishing Skill may require an image readback and public page
check. Adopting that Skill records which version supplies the workflow; it does
not authorize publication. A Codex Plan may schedule the image edit and page
check, but it cannot remove the user's prohibition on publishing. The returned
image and public page can prove facts only when they are bound to the requested
asset and output surface. If the adopted Skill or plan changes, 0.8.3 marks the
old binding for review. It does not intercept the next tool call because this
release has no `PreToolUse` Hook.

## Runtime state model

### L1: immutable task contract

Each prompt is stored in a private, immutable record with a content hash.
Metadata in the session state points to those records. Root human prompts can
create requirements, acceptance items, revisions, and control actions.
Delegated prompts are journaled with delegated authority and cannot create,
cancel, or supersede root requirements.

Supersession is append-only. A later instruction records which earlier item it
replaces; it does not rewrite the earlier record. Negated or ambiguous
supersession language fails closed and leaves the existing requirement active.
Before attribution, quoted spans, blockquotes, code, reply annotations,
attributed text, and system-added text are removed. Only an unquoted explicit
root-user correction with one unique target can supersede an existing item; the
runtime never falls back to “the previous requirement” when the target is
ambiguous. A generic correction word embedded in an operational noun phrase is
not a supersession act: Chinese `修正` is considered a correction verb only
when a requirement-like target appears before or after the correction verb;
an explicit correction with no unique target leaves the old records intact.
In 0.13.2, this unresolved mechanical association does not force the executing
agent to re-confirm clear user authorization. The agent follows the latest
explicit instructions and asks only when the conversation leaves the intended
change unclear. Suggested old targets exclude the current instruction and
terminal items; no unknown target is silently superseded.

### L2: bounded work state and evidence

Each non-control root-user prompt appends one `work-unit/v1` record. Completion
closes only the current unit and its descendants, while related ancestor
requirements remain constraints. A cleanup unit records its bounded purpose and
cannot silently transition into product repair, expanded validation, or remote
mutation.

The latest successful native `update_plan` call is mirrored into
`work_state.plan_snapshot`. Failed plan updates do not replace the last usable
snapshot. The mirror is recovery context only and never controls Codex Plan
mode.

Post-tool evidence records bounded input/output summaries, actor provenance,
outcome, outcome basis, detected subjects, asset IDs, and deterministic surface
capabilities. Structured success/failure is preferred.
Unstructured text and weak success markers are unknown. An exact standalone
completion marker can be successful only when the verification command itself
fails on unmet checks.

Binary and data-URL values are replaced with type, length, and SHA-256 metadata.
Generic typed text remains text; binary omission is based on field and container
semantics rather than a broad base64-looking heuristic.

Schema 6 also maintains a hash-only multimodal asset ledger. Hook payloads and
the bounded transcript tail contribute local-image or data-URL references. The
runtime reads bounded bytes only to calculate SHA-256, byte count, media type,
and dimensions; it stores no image bytes or full local locator. A later tool
event can bind evidence to the same asset hash or to a distinct result-readback
asset.

Late attachment discovery is incremental rather than a per-tool transcript
rescan. A readable transcript is inspected at most once for each pending human
prompt during `PostToolUse`; `PreCompact` and compact/resume `SessionStart`
remain forced recovery opportunities. Only prompt IDs and bounded scan state
are persisted.

Schema 9 retains that completion and proof ledger, accepts schema 7 and 8 only
as read-only migration inputs, and adds append-only work units plus active
release-action ticket state. It also keeps storage for adopted project
instructions and execution plans. Until the root user explicitly adopts
a deterministic, project-relative manifest, that storage does not affect the
task. It keeps bounded instruction-source metadata, contract hashes, phase/gate
state, authorization candidates, drift markers, exact-host coverage, ticket
namespaces, unified-exec sessions, and delegated actor bindings. Natural-language
candidates cannot activate a contract or grant authority. Optional native-plan
binding compares semantic digests and marks changed bindings for review; the
plan mirror remains read-only.

### L2.1: PreToolUse routing (0.13 candidate)

0.13 moves execution approval out of the Guard. The Hook path is now:

1. a stateless router fast path (`cg_hook.py`) classifies the candidate call;
2. only a candidate-heavy envelope reaches the heavy core, which resolves the
   active enforcement profile;
3. `standard` and `strict` candidates allow silently with no state writes, locks, recovery or Git subprocesses.
   Ordinary edits, commits, pushes, tags, and publications are no longer
   gated, no edit-provenance chain is rebuilt before committing, and no
   natural-language authorization prompt is issued;
4. `release` and `observe` take their explicit paths. Under `release`,
   A-tier release identity changes (release-tag creation or push, registry
   publish/yank, and GitHub Release create/update/delete/upload) still
   require one exact, unexpired `action-ticket/v1` binding the repository,
   commit, tag/version, `candidate-closure/v1`, passing publication
   `release-readiness/v3` or explicit legacy `v2`, normalized tool input,
   contract revision, authorization source, and expiry; unknown readiness
   schemas fail closed, the ticket is reserved for one tool-use identity and
   invalidated by candidate or contract drift. `observe` computes the
   identical decision and records bounded would-results without blocking.

Whether an action is within the user's authorization is decided by the main
executing agent from the real conversation, repository rules, and host
permissions. A Context Guard allow was never authorization; the product now
states that explicitly, and pre-0.13 natural-language authorization records
are preserved only as `participation: "historical"` history that never
blocks anything.

The 0.12 edit-provenance chain (`observe_source_pre`/`observe_source_post`,
`prepared_source`, `expected_commits`, and authorization-generation
tracking) is removed from the default path and its helper code is deleted.
`cg_authority.py` and `cg_commit.py` remain in the tree as pure validator and
migration inputs for schema-11 state; they take no part in default-path
decisions.

`scripts/cg_delivery.py` owns the canonical `response-delivery/v1` contract:
domain-separated digests over bounded identifiers and the reply SHA-256 —
never reply text. Stop protocol 4.0.0 records deliveries from a trusted
final reply and closes interrogative requirements as `answered`; delivery
states that cannot be established stay unknown and pending, and execution
obligations always need evidence.

This Hook remains a strong guardrail rather than a complete security
boundary. Platform approvals remain authoritative, and specialized tools that
do not emit Codex Hook events remain listed coverage gaps.

### L3: delegated-agent provenance

`SubagentStart` records a bounded delegated contract and injects the root
authority boundary. `SubagentStop` stores a bounded result summary and checks for
the result envelope fields `Outcome`, `Evidence`, `Validation`, `Limitations`,
and `Next`.

The plugin does not read or copy the delegated agent transcript or hidden
reasoning. A delegation wrapper is accepted as delegated only when runtime
metadata or a currently running agent corroborates it.

### L4: recovery and completion verification

`PreCompact` validates state integrity, saves an atomic recovery snapshot, and
fails closed when the correctness state cannot be trusted. `SessionStart` on
compact/resume restores a bounded packet in this priority order:

1. active requirements and acceptance items;
2. explicit supersessions;
3. latest native-plan mirror;
4. active and recent bounded agent state;
5. recent successful/failed evidence;
6. bounded asset metadata and unresolved proof obligations; and
7. completion rules.

The packet uses a reserved suffix budget: lower-priority sections may be
clipped, but the completion rule cannot be displaced by contract or asset
metadata.

The completion gate is bound to the current turn. Only successful evidence
already captured by the Hook may satisfy a requirement or acceptance item.
In schema 13, an available UserPromptSubmit turn ID is captured in the
hash-bound immutable prompt record. A late PostToolUse result may bind to
that original turn's unique root; its arrival sequence does not prove that
the call began after a later root. Missing or conflicting turn identity
remains unknown, and the default PreToolUse path keeps zero state I/O.
Private staging remains in plugin data and is never appended to the visible
assistant response.

### Stop protocol 4.0.0 delivery semantics (0.13 candidate)

Version 0.13.2 advances this line to Stop protocol 4.0.0
and splits delivery from acceptance. When the trusted final reply verifiably
answers a pure question, Stop records a bounded `response-delivery/v1`
record (owned by `scripts/cg_delivery.py`: session/turn ids, root work-unit
id, associated requirement ids, event source, reply SHA-256, delivery
status, resolution, digest, sequence, and timestamp) and closes that
requirement as `answered`; delivered answers never replay after compaction.
Execution obligations are unchanged: they always need matching evidence, a
delivery state that cannot be established stays unknown and never fabricates
completion, and schema-12 migration marks old pending questions without
trusted delivery facts as "historical answer-delivery uncertain" instead of
re-asking them.

### Stop protocol 3.0.0 (0.12 release)

The 0.9 protocol-authoritative completion change described below was
implemented in the 0.9.x line, and 0.11.0 advanced it to Stop protocol
2.1.0. The published 0.12.0 release advances it to Stop protocol 3.0.0:

- Stop derives intent from the final reply plus the current work unit's
  structured state. Ordinary endings need no commands: when the reply shows a
  verifiable whole completion and the unit holds exactly one determinable
  successful evidence match, the guard binds it and closes the unit itself;
  waiting, external-wait, and deferred boundaries are normalized from
  structured facts and end silently.
- Evidence that is not unique is never auto-selected: the obligation stays
  pending, and only an explicit whole-completion claim can trigger one
  Stop correction that asks for explicit selection or a registered proof.
- The waiting-owner ladder reads only structured facts (authorized assistant
  actions, missing user input, registered external waits, explicit deferrals);
  natural-language classification stays diagnostic and cannot override it.
- Each turn carries a `visible_interruption_budget` of one. A second
  unmet correction ends the turn safely with pending work preserved and
  diagnostics recorded. PreToolUse hard denies of real unauthorized
  high-risk actions are exempt from this budget.
- Default Stop feedback is capped at 240 characters and is anonymous by
  contract: the current unit's pending-item count, one reason, and one next
  step. Detailed IDs and reason codes appear only in `context-guard
  diagnose` or explicit `--full` audits.
- Work-unit lifecycle (schema 10): `active`, `completed`, `awaiting_user`,
  `awaiting_external`, `deferred`, `historical_unresolved`. Migrations
  isolate old active parent chains as `historical_unresolved` — they are
  never silently marked passed — and only a unique explicit resume intent
  reopens a waiting unit.
- Stop subject interpretation (0.12.4): completion diagnostics,
  waiting-owner facts, current-wait checks and ordinary proof selection share
  one bounded clause interpretation. Only an affirmative claim about the
  whole current unit invokes completion evidence checks. Child/external and
  local-phase results, quoted or hypothetical claims, and unknown subjects
  cannot auto-complete the root. Explicit current-unit claims still require
  evidence beside unrelated wait language. Integrity and valid advanced
  checkpoints retain their earlier priority. Typed summaries use enums and
  hashes; they do not persist raw reply clauses or assert external success.
- Wait conditions (schema 11, 0.12.4): every parked unit carries
  bounded typed one-shot wait conditions with auditable raise/release
  provenance. Only the unique matching user-controlled condition is
  released by a real root confirmation or explicit resume; progress
  questions, negated replies, quoted text, and external dependencies never
  release through speech. Unfinished tasks are continuous by default, so
  supplements keep the unit while only an explicit independent-task switch
  opens a sibling root. Recovery, completion, and diagnostics share one
  current-scope projection whose revision binds the deterministic
  `recovery-page` cursor. The subcommand requires an explicit session ID and
  reads complete hash-verified prompt text in bounded chunks, including tail
  constraints beyond the stored summary. Large verification metadata has its
  own chunk offsets and digest. Unreleased waits participate in completion
  checks independently of successful tool evidence. Source-clause hashes
  separate same-type pauses; exact normalized subjects select confirmations.
  Explicit session restrictions are separate requirement records with original
  prompt spans, so switching business tasks does not drop those restrictions.
  A bound registered child start/stop lifecycle can release its end-of-child
  wait; it never certifies a successful result or the parent task. Unsupported
  external producers remain waiting. Recovery cursors exclude transient
  compact/resume bookkeeping and expire when their actual scope changes.

The protocol history below describes the shipped 0.9.x and 2.1.0 behavior
for released versions and remains the baseline that released runtimes
implement.

Proof protocol 1.0.0 derives only deterministic contracts from immutable prompt
signals. Its obligation types cover input-asset inspection, distinct visual
result readback, named path/URL subject readback, and complete-scope coverage.
Complete-scope wording first becomes a candidate; enforcement requires a
prompt-derived expected cardinality or an exact multi-object set and digest.
Qualitative uses such as “完整介绍” or “summarize all changes” abstain to
`legacy_fallback` instead of fabricating an enumerable scope.
An `enforced` contract cannot be weakened after creation. When an attachment or
contract boundary cannot be established, the item is explicitly
`legacy_fallback` and uses the compatible 0.6.3 evidence gate.

`register-proof` authenticates the current session, turn, and private token,
then stores an immutable item/obligation/evidence binding. It rejects failed or
stale evidence, incompatible tool capabilities, wrong subjects/surfaces,
same-image result readbacks, unresolved visual facts, and observed scope sets
that omit any normalized expected identifier. Scope counts and digests are
computed by the runtime rather than accepted as caller claims, and the proof's
expected set must match the prompt-derived cardinality/digest.

Schema 6 retains the schema-5 completion attempt and gives each active attempt one `staged_control` slot. It is
either a verified checkpoint or one typed non-completion disposition:
`continue`, `user_wait`, `external_wait`, or `deferred`. `complete` is not a
disposition; it can be derived only when Stop validates and consumes a
checkpoint covering every non-superseded requirement and acceptance item.
Staging the same control is idempotent, a different control conflicts, and an
intentional change requires `--replace`.

Stop protocol 2.1.0 treats terminal controls as a protocol-authoritative safety lattice.
`user_wait`, `external_wait`, and `deferred` describe safe handoff boundaries.
The legacy `continue` value remains accepted for protocol compatibility but is
advisory only: assistant work continues through tool calls before a terminal
reply, not by forcing a retry after that reply already exists.

The private `stage-checkpoint` and `stage-disposition` CLI commands are
prechecks, not state-writing authorities. `PostToolUse` is the authoritative
staging path: it verifies the exact command, expected data directory, session,
turn, token hash, and output marker before storing the single control. A
structured tool response must report success. When Code Mode provides only raw
stdout, the successful precheck emits the expected marker followed by a final
standalone `Script completed` receipt. The marker alone is not success;
structured failure, an explicit nonzero exit status, or hard failure text takes
priority over the receipt. A request observed only in assistant text, tool
input, or an unsuccessful/unmatched tool result cannot stage anything, and no
control command is recorded as requirement-closing evidence.

Stop protocol 2.1.0 applies this fixed priority:

1. private-state and prompt-boundary integrity are verified first;
2. leaked private checkpoint/disposition metadata fails closed;
3. a staged control is authenticated and structurally validated; malformed,
   stale, replayed, or conflicting control fails closed;
4. a complete hash-verified checkpoint is consumed as `complete`, while a
   partial or invalid checkpoint blocks;
5. explicit user persistence blocks a terminal yield unless the next priority
   establishes a genuine unavailable boundary;
6. `user_wait`, `external_wait`, and `deferred` yield only when their declared
   owner, authorization, and dependency type agrees with the observed facts;
   an assistant declaration cannot erase authorized remaining work or a
   high-risk drift; and
7. legacy `continue`, no staged control, or a terminal-control mismatch yields
   safely and leaves every unresolved requirement pending.

Rejected control and explicit-persistence corrections are capped at two turns.
Classifier 2.3.2 records the observed natural-language outcome, action facts,
and anomalies for diagnosis only. No completion wording, classifier result, or
inferred action ownership can change the protocol outcome, pending state, or
continuation count. `protocol_default` and `protocol_user_persistence` identify
the new authoritative paths; `nlp_hard_gate` remains readable only in legacy
decision history. Classification still reads the full hash-verified prompt
record, and an ambiguous prompt boundary remains an integrity failure.

## Hook lifecycle

| Event | Purpose | Visible context |
| --- | --- | --- |
| `UserPromptSubmit` | journal prompt, classify authority, capture prompt assets, and update requirements/contracts/revisions | activation/status and bounded completion instructions |
| `PreToolUse` | route candidates on the stateless fast path; standard and strict allow silently with no state writes, locks, recovery or Git subprocesses; the release profile enforces exact tier-A tickets and observe records | one bounded deny reason (release tickets or integrity failures); an allow returns no text |
| `PostToolUse` | record bounded evidence/assets/capabilities, observe successful `update_plan`, and authoritatively stage a verified private control request | none — success paths return the empty object |
| `PreCompact` | validate state and write recovery snapshot | continue/fail-closed result |
| `SessionStart` | restore bounded context on compact/resume | recovery packet |
| `SubagentStart` | record delegated lifecycle and inject contract | bounded delegated contract |
| `SubagentStop` | record bounded result envelope | warnings only when needed |
| `Stop` | apply work-unit completion truthfulness, waiting-owner facts, integrity, and one-visible-interruption priority | correction only for verified hard gates, at most once per turn |
| `SessionEnd` | mark session ended, write final recovery; dispatch one bounded detached maintenance pass (never scans or deletes in-process) | none |

Normal success paths are invisible: the nine Hook definitions carry no
persistent `statusMessage`, every allow path returns the plain empty object
with no developer receipt, and the private staging and proof receipts do not
enter the visible event stream. Errors, integrity failures, and denies under
the release profile (ticket failures) remain visible. Under the official Codex matcher
contract — a regex applied to the tool name and its aliases — the
`PreToolUse` matcher is shrunk from `"*"` to exactly the surfaces the
classifier can gate: the Bash shell/unified-exec alias, `apply_patch` with
its `Edit`/`Write` aliases (the hook input still reports `apply_patch`), every
`mcp__` name so near-miss or case-variant mutation methods cannot bypass, and
the bare mutation-method function names. The required matcher is derived from
the live classifier constants and pinned by a contract test, so the two can
never drift. `PostToolUse` keeps the match-everything wire for broad evidence
collection and stays silent on allow.

## Private state

Schema 10 adds the explicit work-unit lifecycle on top of the prior task,
evidence, proof, and completion fields, plus:

- work-unit states (`active`, `completed`, `awaiting_user`,
  `awaiting_external`, `deferred`, `historical_unresolved`) with parentage,
  prompt bindings, and the persisted `last_active_seq` used for unique
  explicit resume; and
- bounded instruction-source metadata and canonical contract digests;
- contract, phase, gate, authorization-candidate, drift, and exact-host
  coverage records;
- `work-unit/v1` parentage and prompt bindings; active `action-ticket/v1`
  identities, candidate-closure/readiness/input digests, lifecycle state, and
  expiry; unified-exec session metadata; and delegated actor bindings; and
- optional semantic native-plan binding with stale-state propagation.

The retained schema-6 task ledger contains:

- session identity and lifecycle timestamps;
- prompt metadata and immutable prompt records;
- requirements, acceptance items, and supersessions;
- evidence with monotonic IDs and bounded retention;
- a hash-only multimodal asset ledger with source type, redacted reference,
  SHA-256, byte count, media type, dimensions, and availability;
- immutable per-item verification contracts plus Proof protocol bindings,
  visual facts, distinct result readbacks, and normalized scope digests;
- `work_state.plan_snapshot`;
- bounded agent records;
- compaction history;
- one turn-bound completion attempt with protocol version, token hash, staging
  timestamp, and a single checkpoint-or-disposition `staged_control`;
- a checkpoint-derived completion record;
- 32 recent unreferenced hash-only Stop decisions, plus source-bound result
  rows still needed to validate passed ordinary completion items. Each keeps
  protocol/classifier versions, decision source, disposition and outcome
  enums, bounded reason/action enums, prompt/reply SHA-256, and no raw reply
  text;
- integrity status and a canonical content hash.

Default checkpoint status is scoped to the current work unit and its
descendants and preserves ancestor requirements as constraints. Explicit
`--full` and `--item` modes provide audit detail; a repeated revision returns a
constant-size unchanged receipt. Writes are atomic. Session operations use a cross-platform lock. State is
validated before use; corrupted state is preserved for diagnosis and rebuilt
only from hash-verified prompt records. Reconstructed requirements return to
pending because prior evidence cannot be silently re-trusted. Schema 1, 2, 3,
and 4 migrate through schema 5 and schema 6 to schema 9 while preserving the
durable ledger. Schema 7 and schema 8 are read-only compatible inputs.
Existing schema-5 items are marked `legacy_fallback`; migration never invents
retroactive proof obligations. Migration
deliberately discards any in-flight completion attempt, token, or staged control
so a stale turn cannot authorize the new protocol.

## Marketplace-only boundary (0.16.0)

Version 0.16.0 removes the custom installer. Official Codex
marketplace operations own registration and installation. Read-only artifact
identities remain, but no project staging, rollback, archive repair or automatic
interpreter binding remains. Existing bindings are still read and validated.
Old-cache object preservation, strict second-operation no-op, normal Hook trust,
GUI discovery and old task continuity require separate native acceptance.
The historical description below records earlier versions only.

## Historical Hook cache lifecycle

The installer archives immutable version trees under
`CODEX_HOME/plugins/cache-archive/codex-context-guard/context-guard/<version>`
and stores their SHA-256 manifests in an atomic trusted index. It archives live
versions before invoking Codex, restores deleted historical live caches after
installation, and archives the newly installed version after parity succeeds.
Read-only runs audit only; `--apply` repairs a live cache only from a valid
archive. Missing or corrupt archive evidence fails closed, and no archive is
auto-pruned.

Product manifests intentionally exclude runtime artifacts such as
`__pycache__` and `.pyc`, but that exclusion does not authorize their deletion.
Before a destructive Codex cache refresh, the 0.8.7 installer compares every
indexed historical live tree with its trusted archive using a separate all-file
SHA-256 view. A differing historical tree is copied into a transaction bundle
outside the replaceable cache root. After refresh, the exact live tree is
restored and verified; the bundle is removed only after success. A pending
bundle is read-only evidence of an interrupted transaction: non-apply diagnosis
fails without writing, while the next managed `--apply` restores it first.
The bundle never becomes archive trust authority, and embedded Git metadata,
symlinks, malformed paths, or invalid hashes fail closed.

A managed apply is not the only actor in this hierarchy. An observed macOS
Codex CLI 0.149.0 host prunes historical versioned live caches when a fresh
task starts and keeps only the registered current version. Open tasks still
reference their trusted versioned path, so a pruned tree breaks their later
Hook invocations even though the trusted archive stays intact. The installer
cannot observe this cleanup while it happens: read-only diagnosis names it
explicitly, and a managed `--apply` restores the exact trees from the archive.

Because an already-open task cannot be told to trust new Hook command bytes,
the 0.8.11 commands carry their own resolution policy: prefer the pinned
`$PLUGIN_ROOT` tree; when it is missing, resolve the newest surviving strictly
semver-named (`X.Y.Z`, exactly three dot-separated numeric components, no
leading zeros), non-symlink Context Guard tree under the managed marketplace
cache root (`CODEX_HOME` when set, otherwise `~/.codex`); otherwise exit 2
with the actionable reinstall hint. The consumed 0.8.10 candidate introduced
the fallback with a looser version gate that is now superseded; its installed
cache bytes remain immutable. The fallback executes only host-
materialized product trees inside that root. It may run a newer runtime than
the one a rescued task originally trusted; consumed caches stay immutable, and
only the trusted archive can restore exact historical bytes.

## Exports and successor packs

`export` produces a redacted project-bounded handoff. `rollover` additionally
requires a user-prepared input, validates file paths and hashes, enforces byte
and file limits, and writes to a new non-overwriting directory. Neither action
creates, activates, retires, or grants authority to a task.

## Maintenance boundary

The 0.6.x line is limited to the schema-5 private turn-control protocol,
diagnostics, compatible cache lifecycle, correctness/security, tests, and
documentation. It does not add a Hook event, matcher, or Codex Hook payload
field; the existing eight-event `hooks.json` wire contract remains compatible.
The unreleased 0.6.0 candidate established this boundary but failed a real Code
Mode raw-stdout fresh gate because its marker-only response was correctly
classified as unknown. Version 0.6.1 changes only the successful private-stage
receipt; state schema 5, Stop protocol 1.0.0, classifier 2.0.0, dispositions,
Stop priority, and all eight Hooks remain unchanged. The installed 0.6.0 cache
is immutable and must not be patched in place or tagged.

The 0.7.x line adds schema 6 and deterministic Proof protocol 1.x while keeping
Stop protocol 1.1.0 and the eight-event Hook wire. Versions 0.7.4, 0.7.5, and
0.7.6 refine completion assertions and future-action binding; 0.7.7 advances
classifier metadata to 2.2.1 while correcting subject, UI-surface, and
structured visual-result classification. None changes the schema or Hook
surface. It
guarantees only displayed `enforced` obligations and does not claim arbitrary
pixel understanding or semantic completeness for `legacy_fallback` items.

The 0.8.x line introduces schema 7 and execution protocol 1.0.0. Version 0.8.3
is the first completed contract-adoption release. It remains on the existing
eight-event Hook wire and adds no `PreToolUse`, tool interception, automatic
ticket reservation, commit/publish action, or authority for uncovered
surfaces.

### Candidate commit scope and target facts (0.12.4)

This section describes the published 0.12.4 runtime. The unreleased 0.13.2
candidate removes the edit-provenance chain and push-binding gates from the
default path; the records and helpers described here survive only as
schema-11 migration and validator inputs.

The root user's affirmative commit-object clauses define the source-scope ceiling. Excluded files, read/test inputs and quoted or delegated statements do not add objects. For example, “commit owned.txt; leave other.txt unchanged” permits only owned.txt. An unresolved explicit ceiling never falls back to inferred edits. Without an explicit file list, only paired, successful current-unit root edit observations can supply source objects.

Permission and preparation are separate. A root instruction to fix a file before committing keeps the ceiling but does not freeze existing dirty bytes as ready. At the commit boundary, the prepared objects must match verified edits from that authorization generation. An already-ready commit request instead freezes the current content when authorized; later drift remains denied. The frozen identity contains the repository and base, exact Git paths, status, mode and blob plus a scope digest. Staged content wins for a staged path even if its worktree differs.

Direct structured PreToolUse/PostToolUse pairs share the session, turn, tool-use
identity, input hash and authority generation. A successful commit must produce
one matching full delta against the frozen parent. A unique complete local Git
readback may reconcile an existing candidate in unchanged scope. Multiple equal
candidates, extra or missing objects, changed blobs, base drift and failed
execution remain distinct unresolved conditions. Printed SHAs are not proof.

An ordinary push target observed from a direct tool invocation is a fact, not
authority. A later root authorization can adopt it only while it is unique and
its repository and commit are unchanged. Force, deletion, other refs and release
operations remain separate. The direct-push gate evaluates the persisted
authorization once; the silent allow wire and its private decision record share
the selected generation from that evaluation. The nested functions.exec host payload contract is
still unverified; no JavaScript or display text is executed to infer it.

Git plumbing uses NUL delimiters and strict reversible UTF-8. Input separator
mapping must resolve uniquely; pathspecs, parent symlink escapes and unsupported
path bytes fail closed. Native Windows filesystem behavior remains a separate
gate from synthetic parser coverage.

### Read-only action routing in 0.13.2

Before a candidate tool call, the core reads the last verified profile without
locking, migrating or repairing the main state. A separate release latch is
written before release state; after a verified exit, the new profile is saved
and the latch is removed last. A damaged main state therefore cannot turn a
known release session into a default session. Existing sessions without these
markers use intact legacy state; if their posture cannot be established,
recognizable publication actions fail closed while ordinary edits and commits
remain available. These files are managed private recovery data, not a security
boundary against arbitrary deletion.

Delivery association requires an explicit current root turn. Delayed or
unbound Stop replies, child replies and malformed/conflicting reply sources
remain unknown. A delivered promise or reply with explicit remaining work
retains pending questions; delivery alone never supplies execution evidence.

### Commentary observation candidate

`cg_commentary.py` reads the Host-selected, session-bound native transcript as
a stable snapshot by streaming at PreCompact and compact/resume SessionStart.
Memory is bounded by one line and a capped identity catalog; the prior prefix
is rehashed rather than trusted from an execution-authorizing checkpoint. The
new independent observation schema separates message completion, unique root
candidate, answer coverage and execution closure. Only the first two may become
known; coverage stays unknown and execution closure stays unchanged. Missing
phase/turn, old roots, conflicts, truncated or oversized snapshots are not
promoted. This sidecar is derived evidence, never execution authority or an
input to existing final-answer closure. See the development status for limits.

The commentary source decoder handles bounded general JSON, including finite
floating-point metadata, separately from the stricter answer-review receipt
protocol. Review selection occurs after full-stream identity checks. An internal
root selection view bypasses the 512-row display window, with independent
per-root message/text budgets and no persisted display-schema change.
