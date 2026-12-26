# CI coverage policy

This snapshot describes 0.19.2. For later changes, see the
[current source policy](https://github.com/GreenLv/codex-context-guard/blob/main/tools/validation/CI_POLICY.md).

A manual full-profile run builds a manifest-exact candidate ZIP only after
the required candidate jobs pass. The artifact includes a source-commit,
runtime-digest, checksum, size and inventory receipt; repeat-pack equality is
checked before upload. Its name binds the workflow commit. Native executors
download and acknowledge these same bytes rather than rebuilding the release
on each platform. This Actions artifact is escrow, not a tag or GitHub Release;
routine pushes and tag creation do not produce another canonical ZIP.

Routine changes need quick feedback without repeating the entire test suite on
every interpreter. Release candidates receive a risk-selected portability screen.
The runtime minimum remains Python 3.10; this policy changes where tests run,
not which interpreters users must install.

## Test, daily and full profiles

The `tests` profile is a narrow source-check profile for explicitly registered
test owners. It derives the complete changed paths from the actual ancestor and
head commits, checks the baseline validation map and unchanged shared fixtures,
then executes the owner, static test importers and registered dynamic family on
Linux 3.10/3.14 and macOS/Windows 3.12. Each module must run at least one test
without an all-skipped result. It does not establish full-candidate, release or
native-install evidence. Unregistered tests, deleted or renamed files, changed
shared setup/import relationships and mixed inputs fall back to daily/full. A
manual daily or full dispatch never becomes `tests`; release artifact creation
still requires the full dispatch and its required summary.


| Profile | Full behavior suite, phase-3 audit and source self-test | Additional checks |
| --- | --- | --- |
| Daily | Ubuntu 3.10 and 3.14; macOS 3.12; Windows 3.12 | Windows 3.10 and 3.14 platform suite and source self-test |
| Full | Ubuntu, macOS and Windows, each on 3.10, 3.11, 3.12, 3.13 and 3.14 | Windows portable installed-runtime acceptance on 3.12 |

Daily coverage has four full lanes and two focused lanes, compared with the old
twelve full lanes. Full coverage has fifteen full lanes and omits the redundant
focused lanes. Python 3.14 is the newest stable minor selected for this policy;
versions are explicit and reviewed when the supported range changes.

Identity, repository, privacy, lint and compile checks run once in either
profile. Windows portable installed-runtime acceptance also runs in daily mode
when the existing change map invalidates native artifact or runtime evidence.
It uses Codex CLI 0.158.0 and checks preflight before execution. This CI job does
not establish real-host trust, model behavior or native desktop acceptance.

The focused suite selects six existing modules in
`tools/validation/run_windows_platform_suite.py`: action grounding, historical
incident regressions, terminal wire handling, Stop process regressions,
acceptance identity and plugin management. These cover physical paths and
quoting, terminal text, subprocess invocation, unusual filenames, cache
integrity and installer no-op behavior. They include the Windows path cases
found during 0.14.3 validation. They do not replace full product regression or
live-host acceptance. Missing modules, empty/all-skipped modules and test errors
fail the runner; capability-specific skips remain visible.

## Selection and release procedure

PRs and main pushes use the same exact-diff `tests` selection where eligible.
Other main pushes select daily coverage for ordinary changes and full coverage for
compatibility, dependencies, launchers, CI policy, shared identity or unknown
inputs. The selector verifies version-only changes to supported metadata by
comparing the actual before and after contents. A changed dependency or Python
constraint remains full. Reader-document changes use daily plus separately
selected artifact checks; packaging implementation changes require full.
Renames and deletions include both sides, and unreadable metadata fails closed to
full. A manually requested daily
profile cannot downgrade the inferred minimum.

A candidate must pass the selected profile and required summary on its exact
commit. A manual daily dispatch requires `base_sha` as the complete actual
baseline commit, a strict ancestor of the candidate; missing, equal or invalid
baselines fail classification. The baseline must cover the whole release diff,
not merely the last commit. If the earlier full run already passed on the exact
commit, reuse it; tag creation does not require another run. Manual full remains
available for compatibility campaigns. CI evidence does not establish live
host behavior, trust or installation.

## Retrying a macOS job that never received a runner

Set the Actions repository variable `CG_MACOS_RETRY` to `enabled` to opt in.
With the variable unset, Candidate CI still reports failures normally. To
stop new requests, unset it. To take over an active run, disable **Retry
unassigned macOS jobs**, cancel its observer and check the current Candidate CI
attempt before retrying manually. Disabling the observer does not cancel
already submitted tests. GitHub provides no atomic compare-and-rerun operation.

The observer starts on the first failed completion of a main push or a
repository-owner dispatch on a live branch in this repository. It uses code
from the default branch at the event SHA. Only the observer gets Actions write
access. It never executes code or downloads artifacts from the failed run.
It handles the ordinary full and daily matrices. Selected tests, full-run
reuse, daily runs with extra portable validation, daily requests promoted to
full, and ambiguous branch/tag names require manual inspection.

The required summary still fails on abandoned jobs. Its diagnostic must
identify exactly the missing required macOS lanes. Each must also have no
runner or steps and both GitHub notices for failed acquisition and macOS
ARM64 capacity. A test failure, manual cancellation, unrecognized evidence
or missing job stops automation. The observer checks for a newer run, changed
branch tip and manual intervention before each request. It asks GitHub to
rerun the failed jobs and their dependents on the same run and revision.
An ambiguous response causes a readback and a stop.

One Ubuntu observer follows the attempts at 30-second intervals. It can
submit up to five additional attempts within two hours of the first
completion. It checks that the missing jobs were rescheduled and verifies the
final matrix, required summary and applicable artifact. Only the original
Candidate CI checks count for acceptance. The observer cannot approve a
merge or release. A stopped observer leaves all candidate results available
for inspection.

## Exact-commit run reuse

The `ci_reuse` job is that rule's real result consumer, and it runs in every
candidate run (it must never be skipped, because the lanes depend on it and
GitHub skips dependents of a skipped job). Its verdict gates only the
full-profile lanes. It queries the official Actions API for completed runs of
this workflow on the exact head commit, re-derives the prior run's
full-coverage facts from its job list, and emits the
`cg-ci-reuse-evidence/v1` receipt (uploaded as
`ci-reuse-evidence-<sha>-<attempt>`) that records the consumed run, its job
conclusions and every check that ran.

Reuse is confirmed only when a prior run on this exact commit, under this
same workflow, completed successfully with every full-profile job passed:
classification, the static gate, all fifteen lanes, the Windows portable
acceptance and the `Candidate CI required` summary. Skipped or missing lanes
mean the run is not a genuine full run — most often a run that itself reused
an even earlier one — and such candidates are skipped, never cited, so reuse
never chains. When the prior run's manifest-exact candidate artifact exists,
its receipt is downloaded and must bind this exact source commit and the
runtime digest of this checkout; the artifact is additional escrow, so its
absence does not block reuse, but any mismatch refuses the verdict.

A confirmed reuse skips the fifteen lanes and the portable acceptance of the
current run and reduces the required summary to `classify`, `static` and
`ci_reuse` — all three still demanded, and any failed or cancelled job
anywhere in the run still fails the summary. Everything else answers denied:
missing evidence, a failed lane on the exact commit, identity drift or any
API or local failure falls back to running the ordinary lanes, which is the
safer direction. Reuse consumes job and artifact evidence only; it does not
establish live host behavior, trust or installation.

Use clean exports of both commits for formal comparisons and recovery timing.
Run the driver with `python -B` and unset `PYTHONPYCACHEPREFIX`. The interpreter
can still read previously compiled files when writes are disabled. The driver
checks `scripts` and `tools/validation` before and after sampling. If compiled
files appear, the run fails and retains any observations already written.
It never cleans or repairs the source trees. In-process samples reload the
runtime and its sibling modules and clear Python's regular expression cache
before each load. The interpreter and standard library remain shared. Record
the driver version and do not combine these results with older measurements.

Formal performance comparison is required when performance-sensitive behavior
changes or a task explicitly requires it; it is not a universal per-release
campaign. Full legacy formal results retain their original semantics. A scoped
formal run uses `perf_ab.py --formal --scope-manifest MANIFEST --attempts N`,
where the manifest declares `perf-scoped/v1`, selected cells, N (at least 20),
exact baseline/candidate runtime digests, and explicit relative and absolute
budgets for each affected metric. The JSON keys are `schema`, `cells`,
`attempts`, `baseline_runtime_digest`, `candidate_runtime_digest`, and
`budgets`. Each metric budget has finite nonnegative `relative` and `absolute`
numbers; `elapsed` is in seconds and `peak_bytes` is in bytes. The budget set
must include `elapsed`, plus `peak_bytes` when `memory_stop` is selected.
Pass that same manifest to
`perf_ab_verdicts.py --scope-manifest MANIFEST RAW`; a partial, failed,
censored, identity-drifted or budget-drifted batch is rejected. Both practical
limits and the statistical lower bounds must be exceeded to report a material
regression. A pass requires the upper bound to exclude exceeding at
least one limit; intervals crossing the decision boundary are inconclusive and
return nonzero. No default tolerance is invented and the tool never automatically
retries or adds samples. Old failures remain unchanged.

PR validation continues to use the change map and its blocking summary. All
candidate lanes remain independent jobs. The final `Candidate CI required` job
runs even after a failure and checks every job required by the resolved profile.
A missing, failed, cancelled or skipped required job fails the summary; only
unselected lanes may be skipped. Missing classification also fails closed.

## Automatic fast-forward for scoped Dependabot updates

The fast-forward workflow runs from `main` after PR validation or HOL scanning
finishes. It considers only an open, same-repository Dependabot PR with one
verified commit directly on current `main`. Two narrow update routes are allowed:

- For `hashgraph-online/ai-plugin-scanner-action`, the sole change must be its
  full-SHA pin and version comment in `.github/workflows/hol-plugin-scanner.yml`,
  with a higher patch release in the same major/minor series. Before scanning,
  the HOL workflow reads `scanner-version.txt` from the pinned Action commit.
  Both reports must identify that scanner version. Invalid metadata fails.
- For `actions/setup-node`, the sole change must be its only full-SHA pin and
  version comment in `.github/workflows/ci.yml`. The old and new versions must
  be stable releases in the same positive major, and the new version must be a
  higher patch or minor. Duplicate or unpinned occurrences, prereleases, major
  upgrades and all other file or line changes are outside scope.

For either route, the Dependabot branch version must match the comment and
upstream tag, and the pinned SHA must equal that tag's resolved commit. The
latest PR validation and HOL scan must pass for the exact PR head, with the
expected job names and scan evidence for the current GitHub test merge. The
same repository, verified Dependabot commit, direct-parent, check freshness,
PR re-read and atomic non-forced main ref update rules apply to both routes.
A successful eligibility check alone is not a merge.

The workflow only fetches Git objects from the PR. It executes the copy of the
merge script from `main`. A private GitHub App installed only on this repository
supplies a short-lived token with Contents and Workflows write permissions.
Configure the `hol-fast-forward` GitHub environment to allow deployments from
`main` alone. Set its `HOL_APP_CLIENT_ID` variable and `HOL_APP_PRIVATE_KEY`
secret through GitHub. Use manual dispatch on `main` to check token issuance
and repository scope without updating refs. Automatic runs compare the previous
`main` SHA in the ref update and let GitHub reject any non-fast-forward. A
successful update triggers the usual `main` push workflows.

### When an update is skipped

Open the **Fast-forward scoped Dependabot updates** run summary to see the
check that is pending, failed or cancelled, or the reason a revision is outside
scope. A failed check gets a separate notice job without permissions. Only the
successful completion path can qualify an update. Changes to
`actions/create-github-app-token` always require manual review. Review this
token issuer's upstream changes and both PR checks before a manual fast-forward.

### Recovering a HOL scanner compatibility failure

**HOL patch recovery** inspects open HOL Action PRs daily at 03:27 UTC.
Run it manually on `main` for a read-only preview. If the Cisco scanner cannot
start its CEL helper and GitHub rejects a missing SARIF location, the workflow
looks for a newer stable patch in the same major and minor series. A newer
release is a candidate for testing, not proof of a fix.

Recovery requires one eligible signed Dependabot change on current `main`,
passing PR validation and the first failed HOL attempt within seven days.
The failed steps, annotations and the three reports for the current test merge
must agree. Cancelled checks, a moving base, a low score, a high-severity
finding, an expired report or a different failure need manual attention.
The summary explains the decision. If the base moved, refresh the PR and
wait for both checks on the new revision.

Only the first attempt of the scheduled run can request an update. A separate
job repeats the checks and uses the single-repository App with Contents write
permission to [request a Dependabot version check](https://docs.github.com/en/rest/dependabot/updates).
This checks the entire root `github-actions` entry and may also find updates
for other Actions. Dependabot chooses which PRs to create or refresh. Follow
the linked job to see whether it produced a new revision. A request alone
does not rerun the old revision or approve a change. New revisions trigger
PR validation and HOL scanning. The same two fast-forward routes above apply.

To stop recovery, disable **HOL patch recovery** and cancel any active run.
A job already submitted to Dependabot can finish. Weekly Dependabot checks
and the existing review rules remain in effect.
