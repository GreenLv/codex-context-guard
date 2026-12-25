"""Classify terminal Candidate CI attempts for the macOS retry controller."""

from __future__ import annotations

from collections.abc import Callable

from tools.validation.ci_policy import (
    CI_LANES,
    DAILY_FOCUSED,
    MACOS_CAPACITY_LANES,
    MACOS_CAPACITY_MARKER,
    TEST_LANES,
    macos_capacity_message,
    required_jobs,
)

REPOSITORY = "GreenLv/codex-context-guard"
SUMMARY = "required"
VERIFY_STEP = "Fail closed over the selected required lanes"
ARTIFACT = "release_artifact"
STATIC_NAMES = {
    "classify": "Classify candidate bytes",
    "static": "Identity, repository, privacy, lint, and compile",
    "ci_reuse": "Exact-commit candidate run reuse",
    "portable_windows": "Windows portable installed-runtime acceptance",
    SUMMARY: "Candidate CI required",
    ARTIFACT: "Manifest-exact candidate artifact",
}
REUSABLE_LANES = {job: (name, runner, python) for job, name, runner, python in CI_LANES}
REUSABLE_LANES.update(
    {
        f"selected_{job}": (name.replace(" / ", " selected / "), runner, python)
        for job, name, runner, python in CI_LANES
        if f"selected_{job}" in TEST_LANES
    }
)
REUSABLE_LANES.update(
    {
        job: (f"Windows platform / Python {python}", "windows-latest", python)
        for job, python in zip(DAILY_FOCUSED, ("3.10", "3.14"))
    }
)


def job_names(required: set[str]) -> dict[str, str]:
    """Use GitHub's nested names only for selected reusable jobs."""
    names = dict(STATIC_NAMES)
    for job, (name, runner, python) in REUSABLE_LANES.items():
        names[job] = f"{name} / {runner} / Python {python}" if job in required else name
    return names


def _check_id(job: dict) -> int:
    job_id = job["id"]
    if (
        job["check_run_url"]
        != f"https://api.github.com/repos/{REPOSITORY}/check-runs/{job_id}"
    ):
        raise ValueError("check run identity does not match its job")
    return job_id


def _verify_step(job: dict, conclusion: str) -> None:
    outcomes = [
        step["conclusion"] for step in job["steps"] if step["name"] == VERIFY_STEP
    ]
    if outcomes != [conclusion] or any(
        step["status"] != "completed"
        or step["conclusion"] not in {"success", "skipped"}
        for step in job["steps"]
        if step["name"] != VERIFY_STEP
    ):
        raise ValueError("required summary has unexpected step results")
    if any(step["status"] != "completed" for step in job["steps"]):
        raise ValueError("required summary has unfinished steps")


def _verify_capacity(job: dict, annotations: Callable[[int], list]) -> None:
    if not (
        job["conclusion"] == "cancelled"
        and job["steps"] == []
        and type(job["runner_id"]) is int
        and job["runner_id"] == 0
        and job["labels"] == ["macos-latest"]
    ):
        raise ValueError("macOS job lacks unassigned-runner evidence")
    expected = {
        (
            "failure",
            "The job was not acquired by Runner of type hosted even after multiple attempts",
        ),
        (
            "notice",
            "Due to capacity constraints, jobs targeting macOS arm64 runners may experience longer queue times.",
        ),
    }
    notes = annotations(_check_id(job))
    if (
        len(notes) != len(expected)
        or {(note["annotation_level"], note["message"]) for note in notes} != expected
    ):
        raise ValueError("macOS job lacks exact GitHub capacity annotations")


def _inspect(
    run: dict, jobs: list, annotations: Callable[[int], list]
) -> tuple[str, set[str]]:
    if (
        run["event"] not in {"push", "workflow_dispatch"}
        or run["status"] != "completed"
    ):
        raise ValueError("run is outside the retry profile or unfinished")
    run_id, attempt = run["id"], run["run_attempt"]
    if (
        type(run_id) is not int
        or run_id <= 0
        or type(attempt) is not int
        or attempt <= 0
    ):
        raise ValueError("invalid run identity")
    if run["conclusion"] not in {"success", "failure"}:
        raise ValueError("run was cancelled or ended in an unsupported state")
    by_name = {job["name"]: job for job in jobs}
    job_ids = {job["id"] for job in jobs}
    if (
        len(by_name) != len(jobs)
        or len(job_ids) != len(jobs)
        or any(type(job_id) is not int or job_id <= 0 for job_id in job_ids)
    ):
        raise ValueError("invalid or duplicate job identity")
    for job in jobs:
        if (
            job["run_id"] != run_id
            or job["run_attempt"] != attempt
            or job["status"] != "completed"
        ):
            raise ValueError("job does not belong to the terminal run attempt")

    for profile in ("full", "daily"):
        required = set(required_jobs(profile, profile == "full")) | {"ci_reuse"}
        names = job_names(required)
        if set(by_name) == set(names.values()):
            break
    else:
        raise ValueError("unsupported attempt job topology")

    by_job = {job: by_name[name] for job, name in names.items()}
    success = run["conclusion"] == "success"
    has_artifact = success and profile == "full" and run["event"] == "workflow_dispatch"
    missing = {job for job in required if by_job[job]["conclusion"] != "success"}
    if success and missing:
        raise ValueError("successful attempt has missing required jobs")
    if not success and (not missing or not missing <= MACOS_CAPACITY_LANES):
        raise ValueError("failed attempt has non-capacity job failures")
    for job in set(by_job) - missing:
        expected = "skipped"
        if job == SUMMARY:
            expected = run["conclusion"]
        elif job in required or (job == ARTIFACT and has_artifact):
            expected = "success"
        if by_job[job]["conclusion"] != expected:
            raise ValueError(f"unexpected conclusion for {job}")

    summary = by_job[SUMMARY]
    _verify_step(summary, run["conclusion"])
    if missing:
        expected_note = macos_capacity_message(profile, missing)
        marker_notes = [
            (note["annotation_level"], note["message"])
            for note in annotations(_check_id(summary))
            if note["message"].startswith(MACOS_CAPACITY_MARKER)
        ]
        if marker_notes != [("notice", expected_note)]:
            raise ValueError("required summary lacks matching capacity diagnostic")
        for job in sorted(missing):
            _verify_capacity(by_job[job], annotations)
    return profile, missing


def inspect_attempt(
    run: dict, jobs: list, annotations: Callable[[int], list]
) -> tuple[str, set[str]]:
    """Return the covered profile and any macOS lanes that need a runner."""
    try:
        return _inspect(run, jobs, annotations)
    except (KeyError, TypeError, AttributeError) as error:
        raise ValueError("invalid run, job, or annotation record") from error
