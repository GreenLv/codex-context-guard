"""Ask Dependabot for fresh validation after a verified HOL/Cisco failure.

Only trusted main code runs. This controller cannot approve a PR or update refs.
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import re
import subprocess
import time
import zipfile
from datetime import datetime

from . import hol_fast_forward as ff
from .hol_evidence import (
    COMPANION,
    PAYLOAD,
    SARIF,
    VERSION,
    object_json,
    validate_report,
)
from .hol_fast_forward import Ineligible, require, summary

ENDPOINT = f"repos/{ff.REPOSITORY}"
UPSTREAM = f"repos/{ff.UPSTREAM_ACTION}"
LOCATION_ERROR = (
    "Code Scanning could not process the submitted SARIF file:\n"
    "locationFromSarifResult: expected at least one location"
)
LIMIT = 1024 * 1024


def validate_archive(raw: bytes, merge: str) -> None:
    """Read three bounded entries in memory. Never trust paths or print payloads."""
    require(0 < len(raw) <= LIMIT, "unexpected archive size")
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        require(
            sorted(z.namelist()) == sorted([COMPANION, PAYLOAD, SARIF]),
            "unexpected report inventory",
        )
        require(
            all(
                0 < f.file_size <= LIMIT
                and not f.flag_bits & 1
                and f.compress_type in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED)
                for f in z.infolist()
            ),
            "unsupported or oversized report",
        )
        doc = object_json(z.read(COMPANION))
        version = doc["scanner_version"]
        require(
            doc["schema"] == "hol-repository-evidence/v1"
            and doc["status"] == "failed"
            and doc["diagnostics"] == ["scanner_not_successful"]
            and doc["source_repository"] == ff.REPOSITORY
            and doc["source_commit"] == doc["workflow_source_commit"] == merge
            and VERSION.fullmatch(version),
            "missing or unrelated failure evidence",
        )
        for name in (PAYLOAD, SARIF):
            data = z.read(name)
            metadata = doc["reports"][name]
            require(
                metadata["status"] == "validated"
                and len(data) == metadata["bytes"]
                and hashlib.sha256(data).hexdigest() == metadata["sha256"],
                "report digest or status mismatch",
            )
            report = object_json(data)
            try:
                validate_report(name, report, merge, ff.REPOSITORY, version)
            except ValueError:
                raise Ineligible("report identity or quality gate failed") from None
            if name == SARIF:
                results = report["runs"][0]["results"]
                missing = [r for r in results if not r.get("locations")]
                require(
                    len(missing) == 1
                    and all(r.get("level") == "note" for r in results)
                    and missing[0]["ruleId"] == "CISCO-SCANNER-UNAVAILABLE",
                    "not an isolated Cisco compatibility failure",
                )
                text = missing[0]["message"]["text"]
                require(
                    "CelRuntimeUnavailable: failed to start cel-go helper" in text
                    and "[Errno 1] Operation not permitted" in text,
                    "Cisco failure does not match the known helper error",
                )


def verify_failure(candidate: ff.Candidate, run: dict) -> None:
    require(
        run["conclusion"] == "failure" and run["run_attempt"] == 1,
        "only an initial failed HOL run qualifies",
    )
    finished = datetime.fromisoformat(run["updated_at"].replace("Z", "+00:00"))
    require(
        0 <= time.time() - finished.timestamp() < 7 * 86400,
        "outside the seven-day recovery window",
    )
    jobs = ff.attempt_jobs(ENDPOINT, run)
    require(
        len(jobs) == 1
        and jobs[0]["name"] == "scan"
        and jobs[0]["conclusion"] == "failure",
        "unexpected scan job",
    )
    job = jobs[0]
    failed = [
        step["name"]
        for step in job["steps"]
        if step["conclusion"] not in ("success", "skipped")
    ]
    require(
        failed == ["HOL Plugin Scanner", "Bind retained reports to checkout identity"],
        "another scan step failed",
    )
    notes = ff.api(f"{ENDPOINT}/check-runs/{job['id']}/annotations?per_page=100")
    errors = sorted(
        n["message"].strip() for n in notes if n["annotation_level"] == "failure"
    )
    require(
        len(notes) < 100
        and errors == [LOCATION_ERROR, "Process completed with exit code 1."],
        "GitHub did not report an isolated missing SARIF location",
    )
    page = ff.api(f"{ENDPOINT}/actions/runs/{run['id']}/artifacts?per_page=100")
    items = page["artifacts"]
    require(
        len(items) == page.get("total_count", 1) == 1
        and items[0]["expired"] is False
        and items[0]["name"] == f"hol-scan-evidence-{candidate.merge}"
        and 0 < items[0]["size_in_bytes"] <= LIMIT,
        "missing or stale HOL evidence",
    )
    archive = ff.command(
        "gh", "api", f"{ENDPOINT}/actions/artifacts/{items[0]['id']}/zip"
    )
    validate_archive(archive, candidate.merge)


def inspect() -> tuple:
    require(
        os.environ["GITHUB_REPOSITORY"] == ff.REPOSITORY
        and os.environ["GITHUB_REF"] == "refs/heads/main"
        and os.environ["GITHUB_EVENT_NAME"] in ("schedule", "workflow_dispatch"),
        "only the default branch in the owning repository can inspect updates",
    )
    repo = ff.api(ENDPOINT)
    base = ff.api(f"{ENDPOINT}/git/ref/heads/main")["object"]["sha"]
    require(
        repo["full_name"] == ff.REPOSITORY
        and ff.SHA.fullmatch(base)
        and base
        == os.environ["GITHUB_SHA"]
        == ff.command("git", "rev-parse", "HEAD").decode().strip(),
        "main moved, wait for the next inspection",
    )
    pulls = ff.api(f"{ENDPOINT}/pulls?state=open&base=main&per_page=100")
    matches = [p for p in pulls if p["head"]["ref"].startswith(ff.BRANCH_PREFIX)]
    require(len(pulls) < 100 and len(matches) == 1, "no unique open HOL Action PR")
    source = matches[0]["head"]
    branch, head = source["ref"], source["sha"]
    require(
        ff.SHA.fullmatch(head) and ff.branch_policy(branch)[1] == ff.UPSTREAM_ACTION,
        "unexpected source ref",
    )
    pr = ff.api(f"{ENDPOINT}/pulls/{matches[0]['number']}")
    candidate = ff.candidate_from_pr(repo, pr, branch, head, base)
    scan = ff.latest_run(candidate, ENDPOINT, repo["id"], ff.HOL_WORKFLOW)
    require(scan["conclusion"] == "failure", "no failed HOL scan to recover")
    validation = ff.passed_run(candidate, ENDPOINT, repo["id"], ff.CHECKS[0])
    old_pin = ff.verify_commit(candidate, ENDPOINT)
    verify_failure(candidate, scan)
    release = ff.api(f"{UPSTREAM}/releases/latest")
    tag = release["tag_name"]
    match = re.fullmatch("v" + ff.ACTION_VERSION, tag)
    require(
        release["draft"] is False and release["prerelease"] is False and match,
        "no stable upstream release",
    )
    old = tuple(map(int, branch.removeprefix(ff.BRANCH_PREFIX).split(".")))
    new = tuple(map(int, match.groups()))
    require(
        new[:2] == old[:2] and new[2] > old[2],
        "Cisco helper blocked, waiting for a newer stable patch in the same series",
    )
    pin = ff.api(f"{UPSTREAM}/commits/{tag}")["sha"]
    require(ff.SHA.fullmatch(pin) and pin != old_pin, "upstream pin did not advance")
    return (
        candidate.number,
        base,
        head,
        candidate.merge,
        scan["id"],
        validation["id"],
        validation["run_attempt"],
        tag[1:],
        pin,
    )


def fingerprint(decision: tuple) -> str:
    return hashlib.sha256(json.dumps(decision).encode()).hexdigest()


def request(recovery_key: str) -> None:
    require(
        os.environ["GITHUB_EVENT_NAME"] == "schedule"
        and os.environ["GITHUB_RUN_ATTEMPT"] == "1",
        "manual previews and reruns cannot request updates",
    )
    require(
        fingerprint(inspect()) == recovery_key,
        "PR, run or upstream changed during inspection",
    )
    result = json.loads(
        ff.command(
            "gh",
            "api",
            "--method",
            "POST",
            "-H",
            "X-GitHub-Api-Version: 2026-03-10",
            f"{ENDPOINT}/dependabot/updates",
            "-f",
            "package_ecosystem=github-actions",
            "-f",
            "directory=/",
            "-f",
            "target_branch=main",
            app=True,
        )
    )
    job = result["job_id"]
    if (
        type(job) is not int
        or job <= 0
        or result.get("errors")
        or result.get("status") not in ("queued", "running", "completed", "in_progress")
        or result.get("target_branch") != "main"
        or result.get("package_ecosystem") != "github-actions"
    ):
        raise ff.OperationFailed("Dependabot returned an invalid or failed job")
    summary(
        "Update requested",
        f"[Dependabot job {job}](https://github.com/{ff.REPOSITORY}/network/updates/{job}). "
        "Only a new PR revision with passing validation and HOL evidence can advance",
    )


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--request", action="store_true")
    args = parser.parse_args(argv)
    try:
        if args.request:
            request(os.environ["RECOVERY_KEY"])
        else:
            decision = inspect()
            summary(
                "Cisco helper blocked",
                f"PR #{decision[0]} failed SARIF upload. "
                f"Candidate patch {decision[-2]} needs fresh checks",
            )
            if (
                os.environ["GITHUB_EVENT_NAME"] == "schedule"
                and os.environ["GITHUB_RUN_ATTEMPT"] == "1"
            ):
                with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as output:
                    print("key=" + fingerprint(decision), file=output)
            else:
                summary("Preview only", "No update requested")
    except Ineligible as exc:
        summary("Recovery skipped", str(exc))
    except (
        ff.OperationFailed,
        subprocess.TimeoutExpired,
        OSError,
        KeyError,
        TypeError,
        ValueError,
        IndexError,
        zipfile.BadZipFile,
        RuntimeError,
    ) as exc:
        summary(
            "Recovery stopped",
            f"{type(exc).__name__}. Review workflow evidence and permissions",
        )
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
