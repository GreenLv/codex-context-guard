"""Bounded observer for the first completion of a Candidate CI run."""

import json
import os
import re
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path
from urllib.parse import quote, urlencode

from tools.validation.ci_policy import CI_LANES
from tools.validation.macos_capacity import inspect_attempt

REPO = "GreenLv/codex-context-guard"
CANDIDATE = ".github/workflows/ci.yml"
OBSERVER = ".github/workflows/macos-retry.yml"
MAX_RETRIES = 5
BUDGET = 120 * 60
POLL = 30
LANES = {
    key: f"{name} / {runner} / Python {version}"
    for key, name, runner, version in CI_LANES
}


class Stop(Exception):
    """No further writes allowed."""


def require(ok, reason):
    if not ok:
        raise Stop(reason)


def api(path, *, post=False):
    # All paths are constructed locally. Never follow URLs supplied by a job.
    cmd = ["gh", "api", "--hostname", "github.com"]
    if post:
        cmd += ["--method", "POST", "--silent"]
    result = subprocess.run(
        cmd + [f"repos/{REPO}/{path}"], timeout=20, check=True, capture_output=True
    )
    return None if post else json.loads(result.stdout)


def identity(run, repo_id):
    for key in ("repository", "head_repository"):
        require(
            run[key]["id"] == repo_id and run[key]["full_name"] == REPO,
            "foreign repository",
        )
    require(
        run["path"] == CANDIDATE and run["name"] == "Candidate CI", "other workflow"
    )
    branch = run["head_branch"]
    event = run["event"]
    require(
        (event == "push" and branch == "main")
        or (
            event == "workflow_dispatch" and run["actor"]["login"] == REPO.split("/")[0]
        ),
        "untrusted trigger",
    )
    require(
        re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_./-]{0,200}", branch)
        and ".." not in branch
        and "//" not in branch,
        "unexpected branch",
    )
    require(re.fullmatch("[0-9a-f]{40}", run["head_sha"]), "invalid revision")
    require(type(run["id"]) is int and run["id"] > 0, "invalid run")
    return (
        run["id"],
        run["workflow_id"],
        run["head_sha"],
        branch,
        event,
        run["actor"]["id"],
    )


def watch(event, *, request=api, now=time.time, sleep=time.sleep):
    repo = event["repository"]
    first = event["workflow_run"]
    require(
        event["action"] == "completed"
        and repo["full_name"] == REPO
        and repo["default_branch"] == "main",
        "unexpected event",
    )
    key = identity(first, repo["id"])
    require(
        first["run_attempt"] == 1
        and first["status"] == "completed"
        and first["conclusion"] == "failure",
        "not initial failure",
    )
    deadline = (
        datetime.fromisoformat(first["updated_at"].replace("Z", "+00:00")).timestamp()
        + BUDGET
    )
    require(0 < deadline - now() <= BUDGET + 60, "stale completion")
    run_id, workflow_id, sha, branch, trigger, _ = key
    path = f"actions/runs/{run_id}"

    def current():
        run = request(path)
        require(identity(run, repo["id"]) == key, "source changed")
        return run

    def authorize(run):
        controller = request("actions/workflows/macos-retry.yml")
        require(
            controller["path"] == OBSERVER and controller["state"] == "active",
            "disabled",
        )
        workflow = request("actions/workflows/ci.yml")
        require(
            workflow["id"] == workflow_id
            and workflow["path"] == CANDIDATE
            and workflow["state"] == "active",
            "candidate workflow changed",
        )
        query = urlencode({"branch": branch, "per_page": 1})
        newest = request(f"actions/workflows/ci.yml/runs?{query}")["workflow_runs"]
        require(len(newest) == 1 and newest[0]["id"] == run_id, "superseded run")
        ref = request("git/ref/heads/" + quote(branch, safe="/"))
        require(
            ref["ref"] == "refs/heads/" + branch and ref["object"]["sha"] == sha,
            "branch moved",
        )
        if trigger == "workflow_dispatch":
            # The REST head_branch alone cannot distinguish a same-named tag.
            tags = request("git/matching-refs/tags/" + quote(branch, safe="/"))
            require(tags == [], "ambiguous candidate ref")
        latest = current()
        require(
            latest["run_attempt"] == run["run_attempt"]
            and latest["status"] == "completed"
            and latest["conclusion"] == "failure"
            and latest["updated_at"] == run["updated_at"],
            "attempt changed",
        )
        require(now() < deadline, "budget exhausted")

    def notes(job_id):
        return request(f"check-runs/{job_id}/annotations?per_page=100")

    run = current()
    profile = None
    previous = {}
    for attempt in range(1, MAX_RETRIES + 2):
        require(
            run["run_attempt"] == attempt and run["status"] == "completed",
            "already handled",
        )
        require(run["conclusion"] in ("failure", "success"), "cancelled or incomplete")
        data = request(f"{path}/attempts/{attempt}/jobs?per_page=100")
        jobs = data["jobs"]
        require(data["total_count"] == len(jobs), "incomplete job list")
        selected, missing = inspect_attempt(run, jobs, notes)
        require(profile is None or selected == profile, "profile changed")
        profile = selected
        by_name = {job["name"]: job for job in jobs}
        if previous:
            require(
                missing <= previous.keys()
                and all(
                    by_name[LANES[lane]]["started_at"]
                    and by_name[LANES[lane]]["started_at"] != start
                    for lane, start in previous.items()
                ),
                "missing re-queue evidence",
            )
        print(
            f"run={run_id} attempt={attempt} profile={profile} missing={sorted(missing)}",
            flush=True,
        )
        if not missing:
            require(run["conclusion"] == "success", "unresolved failure")
            return
        require(attempt <= MAX_RETRIES, "retry limit reached")
        previous = {lane: by_name[LANES[lane]]["started_at"] for lane in missing}
        authorize(run)
        # No conditional rerun API exists. Never repeat a POST for this attempt.
        try:
            request(f"{path}/rerun-failed-jobs", post=True)
        except (OSError, subprocess.SubprocessError):
            latest = current()
            print(f"uncertain request; observed attempt={latest['run_attempt']}")
            raise Stop("ambiguous rerun response") from None
        submitted = now()
        while now() < deadline:
            sleep(min(POLL, deadline - now()))
            run = current()
            if run["run_attempt"] == attempt:
                require(now() - submitted < 120, "rerun not acknowledged")
                continue
            require(
                run["run_attempt"] == attempt + 1
                and run["triggering_actor"]["login"] == "github-actions[bot]",
                "manual intervention",
            )
            if run["status"] == "completed":
                break
        else:
            raise Stop("budget exhausted")


def main():
    try:
        require(
            os.environ["GITHUB_REPOSITORY"] == REPO
            and os.environ["GITHUB_EVENT_NAME"] == "workflow_run"
            and os.environ["GITHUB_REF"] == "refs/heads/main"
            and os.environ["GITHUB_RUN_ATTEMPT"] == "1",
            "unexpected controller context",
        )
        watch(json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_bytes()))
    except Stop as exc:
        print(f"Stopped: {exc}", file=sys.stderr)
        return 1
    except (
        KeyError,
        ValueError,
        TypeError,
        AttributeError,
        OSError,
        subprocess.SubprocessError,
    ) as exc:
        print(f"Evidence or API error: {type(exc).__name__}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
