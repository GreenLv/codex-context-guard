"""Fast-forward scoped, verified Dependabot Action updates from trusted main code."""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlencode

from scripts.audit_commit_identity import violations

from .hol_action import (
    ACTION_VERSION,
    HOL_PATH,
    HOL_WORKFLOW,
    PIN,
    SHA_PATTERN,
    UPSTREAM_ACTION,
)

REPOSITORY = "GreenLv/codex-context-guard"
BRANCH_PREFIX = f"dependabot/github_actions/{UPSTREAM_ACTION}-"
NODE_ACTION = "actions/setup-node"
NODE_PATH = ".github/workflows/ci.yml"
NODE_BRANCH_PREFIX = f"dependabot/github_actions/{NODE_ACTION}-"
NODE_PIN = re.compile(
    rf"(?m)^([ ]+-[ ]+uses: {re.escape(NODE_ACTION)}@)({SHA_PATTERN})( # v){ACTION_VERSION}$".encode()
)
NODE_OCCURRENCE = re.compile(
    rb"(?im)^[ \t]*(?:-[ \t]*)?uses:[ \t]*"
    rb"(?:(?:[>|][+-]?[ \t]*(?:\#[^\r\n]*)?\r?\n[ \t]*)|(?:\r?\n[ \t]*))?"
    rb"[\"']?actions/setup-node(?:@|[\"']|[ \t]|$)"
)
DEPENDABOT_ID = 49699333
SHA = re.compile(SHA_PATTERN)
CHECKS = (("validation-shadow.yml", "PR validation required"), (HOL_WORKFLOW, "scan"))
UPDATE_MAIN = """
mutation($repository: ID!, $base: GitObjectID!, $head: GitObjectID!) {
  updateRefs(input: { repositoryId: $repository, refUpdates: [
    { name: "refs/heads/main", beforeOid: $base, afterOid: $head, force: false }
  ] }) { clientMutationId }
}
"""


class Ineligible(Exception):
    """A PR falls outside the approved scope or has incomplete checks."""


class OperationFailed(Exception):
    """An unexpected execution or readback failure with no raw output."""


@dataclass(frozen=True)
class Candidate:
    number: int
    head: str
    branch: str
    base: str
    merge: str


def command(*args: str, app: bool = False) -> bytes:
    env = os.environ.copy()
    token = env.pop("HOL_APP_TOKEN", None)
    if app:
        if not token:
            raise OperationFailed("installation token is missing")
        env["GH_TOKEN"] = token
    result = subprocess.run(args, capture_output=True, env=env, timeout=60, check=False)
    if result.returncode != 0:
        raise OperationFailed(f"{args[0]} operation failed")
    return result.stdout


def api(path: str, *, app: bool = False):
    return json.loads(command("gh", "api", path, app=app))


def require(condition: bool, reason: str) -> None:
    if not condition:
        raise Ineligible(reason)


def candidate_from_pr(repo: dict, pr: dict, branch: str, head: str, base: str) -> Candidate:
    author, source, target = pr["user"], pr["head"], pr["base"]
    require(
        pr["state"] == "open" and pr["draft"] is False
        and (author["id"], author["login"], author["type"]) == (
            DEPENDABOT_ID, "dependabot[bot]", "Bot"
        )
        and (source.get("repo") or {}).get("id") == repo["id"] == target["repo"]["id"]
        and (source["ref"], source["sha"], target["ref"], target["sha"]) == (
            branch, head, "main", base
        ),
        "PR author, repository, branch or commit is outside scope",
    )
    require(
        pr["commits"] == 1 and pr["mergeable"] is True
        and SHA.fullmatch(pr["merge_commit_sha"] or "") is not None,
        "PR must have one commit and a current GitHub test merge",
    )
    return Candidate(pr["number"], head, branch, base, pr["merge_commit_sha"])


def changed_pin(before: bytes, after: bytes) -> tuple[str, str]:
    old, new = tuple(PIN.finditer(before)), tuple(PIN.finditer(after))
    require(len(old) == len(new) == 1, "HOL Action must have exactly one full SHA and version")
    old_pin, new_pin = old[0], new[0]
    old_sha, new_sha = old_pin[2], new_pin[2]
    old_version = tuple(map(int, old_pin.groups()[3:]))
    new_version = tuple(map(int, new_pin.groups()[3:]))
    require(
        old_sha != new_sha and old_version[:2] == new_version[:2]
        and new_version[2] > old_version[2],
        "HOL Action update is outside the patch release series",
    )
    require(
        before[:old_pin.start(2)] + new_pin[2] + old_pin[3]
        + b".".join(new_pin.groups()[3:]) + before[old_pin.end():] == after,
        "HOL workflow contains changes outside the Action pin",
    )
    return ".".join(map(str, new_version)), new_sha.decode("ascii")


def changed_node_pin(before: bytes, after: bytes) -> tuple[str, str]:
    """Require exactly one stable same-major setup-node patch or minor update."""
    old, new = tuple(NODE_PIN.finditer(before)), tuple(NODE_PIN.finditer(after))
    require(
        len(old) == len(new) == 1
        and len(tuple(NODE_OCCURRENCE.finditer(before))) == 1
        and len(tuple(NODE_OCCURRENCE.finditer(after))) == 1,
        "setup-node must occur exactly once with a full SHA and stable version",
    )
    old_pin, new_pin = old[0], new[0]
    old_sha, new_sha = old_pin[2], new_pin[2]
    old_version = tuple(map(int, old_pin.groups()[3:]))
    new_version = tuple(map(int, new_pin.groups()[3:]))
    require(
        old_sha != new_sha and old_version[0] > 0
        and old_version[0] == new_version[0] and new_version > old_version,
        "setup-node update must be a higher stable patch or minor in the same major",
    )
    require(
        before[:old_pin.start(2)] + new_pin[2] + old_pin[3]
        + b".".join(new_pin.groups()[3:]) + before[old_pin.end():] == after,
        "CI workflow contains changes outside the setup-node pin",
    )
    return ".".join(map(str, new_version)), new_sha.decode("ascii")


def branch_policy(branch: str) -> tuple[str, str, str]:
    """Resolve only the two explicitly supported Dependabot branches."""
    for prefix, action, path in (
        (BRANCH_PREFIX, UPSTREAM_ACTION, HOL_PATH),
        (NODE_BRANCH_PREFIX, NODE_ACTION, NODE_PATH),
    ):
        if isinstance(branch, str) and re.fullmatch(re.escape(prefix) + ACTION_VERSION, branch):
            return prefix, action, path
    raise Ineligible("completion event is outside the Dependabot Action update scope")


def verify_commit(candidate: Candidate, endpoint: str) -> str:
    head, base = candidate.head, candidate.base
    prefix, action, path = branch_policy(candidate.branch)
    commit = api(f"{endpoint}/commits/{head}")
    require(
        commit["sha"] == head and [parent["sha"] for parent in commit["parents"]] == [base]
        and (commit.get("author") or {}).get("id") == DEPENDABOT_ID
        and commit["commit"]["verification"]["verified"] is True,
        "candidate must be a verified Dependabot commit directly on current main",
    )
    # Fetch objects for inspection. The workflow never checks out or executes PR code.
    command(
        "git", "fetch", "--no-tags", "--no-recurse-submodules", "origin",
        f"refs/pull/{candidate.number}/head",
    )
    require(command("git", "rev-parse", "FETCH_HEAD").decode().strip() == head,
            "PR head moved while fetching")
    require(not violations(Path.cwd(), [head]), "commit identity audit failed")

    raw = command("git", "diff-tree", "--no-commit-id", "--no-abbrev", "--no-renames", "-r", base, head)
    require(
        re.fullmatch(rb":100644 100644 [0-9a-f]{40} [0-9a-f]{40} M\t"
                     + re.escape(path.encode()) + rb"\n", raw) is not None,
        "PR must change only its scoped regular workflow file",
    )
    before = command("git", "show", f"{base}:{path}")
    after = command("git", "show", f"{head}:{path}")
    version, sha = changed_pin(before, after) if action == UPSTREAM_ACTION else changed_node_pin(before, after)
    require(candidate.branch == prefix + version, "Dependabot ref and target version differ")
    tag = api(f"repos/{action}/commits/v{version}")
    require(tag["sha"] == sha, "Action SHA differs from the upstream release tag")
    return sha


def summary(title: str, detail: str) -> None:
    """Only pass fixed reasons, validated identifiers and trusted check names."""
    line = f"**{title}** — {detail}."
    print(line)
    path = os.environ.get("GITHUB_STEP_SUMMARY")
    if path:
        with Path(path).open("a", encoding="utf-8") as stream:
            print(line + "\n", file=stream)


def latest_run(candidate: Candidate, endpoint: str, repo_id: int, workflow: str) -> dict:
    label = "HOL scan" if workflow == HOL_WORKFLOW else "PR validation"
    runs = api(f"{endpoint}/actions/workflows/{workflow}/runs?"
               f"event=pull_request&head_sha={candidate.head}&per_page=1")["workflow_runs"]
    require(bool(runs), f"waiting for {label} to start")
    run = runs[0]
    require(
        (run["event"], run["path"], run["head_sha"], run["head_branch"]) == (
            "pull_request", f".github/workflows/{workflow}", candidate.head, candidate.branch
        ) and (run.get("head_repository") or {}).get("id") == repo_id,
        f"{label} does not match this PR head or repository",
    )
    require(run["status"] == "completed", f"waiting for {label} to complete")
    return run


def attempt_jobs(endpoint: str, run: dict) -> list:
    path = f"{endpoint}/actions/runs/{run['id']}/attempts/{run['run_attempt']}"
    page = api(f"{path}/jobs?per_page=100")
    jobs = page["jobs"]
    require(len(jobs) == page.get("total_count", len(jobs)) < 100, "incomplete job list")
    return jobs


def passed_run(candidate: Candidate, endpoint: str, repo_id: int, check: tuple[str, str]) -> dict:
    workflow, job = check
    run = latest_run(candidate, endpoint, repo_id, workflow)
    require(run["conclusion"] == "success",
            f"{job} did not pass, inspect the latest attempt before merging")
    jobs = attempt_jobs(endpoint, run)
    require([item["conclusion"] for item in jobs if item["name"] == job] == ["success"],
            f"{job} is missing, duplicated or unsuccessful")
    return run


def verify_checks(candidate: Candidate, endpoint: str, repo_id: int) -> None:
    for check in CHECKS:
        run = passed_run(candidate, endpoint, repo_id, check)
        if check[0] == HOL_WORKFLOW:
            artifacts = api(f"{endpoint}/actions/runs/{run['id']}/artifacts?per_page=100")["artifacts"]
            require(
                [item["expired"] for item in artifacts
                 if item["name"] == f"hol-scan-evidence-{candidate.merge}"] == [False],
                "HOL scan does not attest the current GitHub test merge",
            )


def evaluate(repo: dict, endpoint: str, run: dict) -> Candidate:
    branch, head = run["head_branch"], run["head_sha"]
    require(
        run["event"] == "pull_request" and run["conclusion"] == "success"
        and (run.get("head_repository") or {}).get("id") == repo["id"]
        and SHA.fullmatch(head) is not None,
        "completion event is outside the Dependabot Action update scope",
    )
    branch_policy(branch)
    owner = repo["full_name"].split("/")[0]
    query = urlencode({"state": "open", "base": "main", "head": f"{owner}:{branch}"})
    pulls = api(f"{endpoint}/pulls?{query}")
    require(len(pulls) == 1, "no unique open PR for this head branch")
    pr = api(f"{endpoint}/pulls/{pulls[0]['number']}")
    base = api(f"{endpoint}/git/ref/heads/main")["object"]["sha"]
    require(SHA.fullmatch(base) is not None and base == os.environ["GITHUB_SHA"]
            and command("git", "rev-parse", "HEAD").decode().strip() == base,
            "main advanced after the trusted workflow started")
    candidate = candidate_from_pr(repo, pr, branch, head, base)
    verify_checks(candidate, endpoint, repo["id"])
    verify_commit(candidate, endpoint)
    return candidate


def fast_forward(repo: dict, endpoint: str, candidate: Candidate) -> None:
    current = api(f"{endpoint}/pulls/{candidate.number}")
    require(candidate_from_pr(repo, current, candidate.branch, candidate.head, candidate.base)
            == candidate, "PR moved before the fast-forward")
    # GitHub compares the old main SHA atomically and refuses non-fast-forwards.
    command("gh", "api", "graphql", "-f", f"query={UPDATE_MAIN}",
            "-f", f"repository={repo['node_id']}", "-f", f"base={candidate.base}",
            "-f", f"head={candidate.head}", app=True)
    main = api(f"{endpoint}/git/ref/heads/main")["object"]["sha"]
    if main != candidate.head:
        raise OperationFailed("fast-forward response did not match main readback")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--apply", action="store_true")
    mode.add_argument("--check-installation", action="store_true")
    args = parser.parse_args()
    try:
        event_name = os.environ["GITHUB_EVENT_NAME"]
        if os.environ["GITHUB_REPOSITORY"] != REPOSITORY or os.environ["GITHUB_REF"] != "refs/heads/main":
            raise OperationFailed("workflow must run from main in the owning repository")
        if args.check_installation:
            if event_name != "workflow_dispatch":
                raise OperationFailed("installation check requires manual dispatch")
            install = api("installation/repositories", app=True)
            if install["total_count"] != 1 or [repo["full_name"] for repo in install["repositories"]] != [REPOSITORY]:
                raise OperationFailed("installation token scope did not match this repository")
            print("GitHub App installation token can access only this repository.")
            return 0
        if event_name != "workflow_run":
            raise OperationFailed("fast-forward requires a workflow completion event")
        endpoint = f"repos/{REPOSITORY}"
        repo = api(endpoint)
        event = json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_text(encoding="utf-8"))
        candidate = evaluate(repo, endpoint, event["workflow_run"])
        if args.apply:
            fast_forward(repo, endpoint, candidate)
            summary("Merged", f"Fast-forwarded main to {candidate.head} from PR #{candidate.number}")
        else:
            with Path(os.environ["GITHUB_OUTPUT"]).open("a", encoding="utf-8") as output:
                print("eligible=true", file=output)
            summary("Eligible", f"PR #{candidate.number} passed initial checks, rechecking before update")
    except Ineligible as exc:
        summary("Fast-forward skipped", str(exc))
    except (OperationFailed, OSError, KeyError, IndexError, TypeError, ValueError,
            subprocess.TimeoutExpired) as exc:
        detail = str(exc) if isinstance(exc, OperationFailed) else type(exc).__name__
        summary("Fast-forward check failed", detail)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
