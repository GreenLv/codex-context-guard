"""Test the narrow distinction between macOS capacity and workflow failures."""

import contextlib
import copy
import io
import json
import os
import unittest
from unittest import mock

from tools.validation import ci_policy as policy
from tools.validation import macos_capacity as capacity
from tools.validation.verify_required_jobs import SummaryError

CAPACITY_NOTES = [
    {
        "annotation_level": "failure",
        "message": "The job was not acquired by Runner of type hosted even after multiple attempts",
    },
    {
        "annotation_level": "notice",
        "message": "Due to capacity constraints, jobs targeting macOS arm64 runners may experience longer queue times.",
    },
]


def attempt_fixture(profile="full", unavailable=None, event="workflow_dispatch"):
    if unavailable is None:
        unavailable = {"macos_py312"}
    portable = profile == "full"
    required = set(policy.required_jobs(profile, portable)) | {"ci_reuse"}
    names = capacity.job_names(required)
    conclusion = "failure" if unavailable else "success"
    run = {
        "id": 71,
        "run_attempt": 1,
        "event": event,
        "status": "completed",
        "conclusion": conclusion,
    }
    needs, notes, jobs = {}, {}, {}
    for index, (job, name) in enumerate(names.items(), 100):
        outcome = "success" if job in required else "skipped"
        if job in unavailable:
            outcome = "cancelled"
            notes[index] = copy.deepcopy(CAPACITY_NOTES)
        if job == capacity.SUMMARY:
            outcome = conclusion
            if unavailable:
                notes[index] = [
                    {
                        "annotation_level": "notice",
                        "message": policy.macos_capacity_message(profile, unavailable),
                    }
                ]
        if (
            job == capacity.ARTIFACT
            and portable
            and event == "workflow_dispatch"
            and not unavailable
        ):
            outcome = "success"
        if job not in {capacity.SUMMARY, capacity.ARTIFACT}:
            needs[job] = {"result": "abandoned" if job in unavailable else outcome}
        jobs[job] = {
            "id": index,
            "run_id": run["id"],
            "run_attempt": run["run_attempt"],
            "status": "completed",
            "name": name,
            "conclusion": outcome,
            "labels": ["macos-latest"] if job in unavailable else [],
            "runner_id": 0 if job in unavailable else 42,
            "steps": [
                {
                    "name": capacity.VERIFY_STEP,
                    "status": "completed",
                    "conclusion": outcome,
                }
            ]
            if job == capacity.SUMMARY
            else [],
            "check_run_url": f"https://api.github.com/repos/{capacity.REPOSITORY}/check-runs/{index}",
        }
    return run, jobs, notes, needs


class MacOSCapacityTests(unittest.TestCase):
    def test_multi_job_capacity_and_success_both_profiles(self):
        for profile, unavailable, event in (
            ("full", {"macos_py310", "macos_py312"}, "workflow_dispatch"),
            ("daily", {"macos_py312"}, "push"),
            ("full", set(), "workflow_dispatch"),
            ("full", set(), "push"),
            ("daily", set(), "push"),
        ):
            with self.subTest(profile=profile, unavailable=unavailable, event=event):
                run, jobs, notes, _ = attempt_fixture(profile, unavailable, event)
                self.assertEqual(
                    capacity.inspect_attempt(
                        run, list(jobs.values()), notes.__getitem__
                    ),
                    (profile, unavailable),
                )

    def test_rejects_missing_conflicting_and_misattributed_evidence(self):
        for mutation in (
            "cancelled workflow",
            "mismatched attempt",
            "mixed failure",
            "unknown job",
            "duplicate job",
            "assigned runner",
            "started step",
            "different label",
            "missing capacity annotation",
            "similar unofficial annotation",
            "mismatched annotation identity",
            "no summary marker",
            "different summary marker",
            "wrong failed summary step",
            "summary skipped",
            "timeout",
            "missing runner field",
            "unknown event",
            "incomplete step",
            "premature artifact",
        ):
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                run, jobs, notes, _ = attempt_fixture()
                lane = jobs["macos_py312"]
                summary = jobs[capacity.SUMMARY]
                if mutation == "cancelled workflow":
                    run["conclusion"] = "cancelled"
                if mutation == "unknown event":
                    run["event"] = "pull_request"
                if mutation == "mismatched attempt":
                    lane["run_attempt"] += 1
                if mutation == "mixed failure":
                    jobs["windows_py312"]["conclusion"] = "failure"
                if mutation == "unknown job":
                    lane["name"] = "Unexpected macOS job"
                if mutation == "duplicate job":
                    jobs["duplicate"] = dict(lane)
                if mutation == "assigned runner":
                    lane["runner_id"] = 42
                if mutation == "started step":
                    lane["steps"] = [{"name": "Checkout"}]
                if mutation == "different label":
                    lane["labels"] = ["macos-15-intel"]
                if mutation == "missing capacity annotation":
                    notes[lane["id"]].pop()
                if mutation == "similar unofficial annotation":
                    notes[lane["id"]][0]["message"] += " cancelled manually"
                if mutation == "mismatched annotation identity":
                    lane["check_run_url"] = summary["check_run_url"]
                if mutation == "no summary marker":
                    del notes[summary["id"]]
                if mutation == "different summary marker":
                    notes[summary["id"]][0]["message"] += ",macos_py310"
                if mutation == "wrong failed summary step":
                    summary["steps"][0]["name"] = "Checkout"
                if mutation == "summary skipped":
                    summary["conclusion"] = "skipped"
                if mutation == "timeout":
                    lane["conclusion"] = "timed_out"
                if mutation == "missing runner field":
                    del lane["runner_id"]
                if mutation == "incomplete step":
                    summary["steps"][0]["status"] = "in_progress"
                if mutation == "premature artifact":
                    jobs[capacity.ARTIFACT]["conclusion"] = "success"
                capacity.inspect_attempt(run, list(jobs.values()), notes.__getitem__)

    def test_success_requires_every_lane_and_candidate_artifact(self):
        for job in ("macos_py312", "portable_windows", "ci_reuse", capacity.ARTIFACT):
            with self.subTest(job=job), self.assertRaises(ValueError):
                run, jobs, notes, _ = attempt_fixture(unavailable=set())
                jobs[job]["conclusion"] = "skipped"
                capacity.inspect_attempt(run, list(jobs.values()), notes.__getitem__)

    def test_verify_emits_only_matching_marker_and_still_fails(self):
        for mixed_failure, requested in (
            (False, "auto"),
            (False, "full"),
            (False, "daily"),
            (True, "full"),
        ):
            with self.subTest(mixed_failure=mixed_failure, requested=requested):
                _, _, _, needs = attempt_fixture(
                    unavailable={"macos_py310", "macos_py312"}
                )
                if mixed_failure:
                    needs["static"]["result"] = "failure"
                arguments = [
                    "ci_policy",
                    "verify",
                    "--profile",
                    "full",
                    "--portable",
                    "true",
                    "--needs-json",
                    json.dumps(needs),
                ]
                stdout = io.StringIO()
                with (
                    mock.patch.dict(os.environ, {"CI_REQUESTED_PROFILE": requested}),
                    mock.patch("sys.argv", arguments),
                    contextlib.redirect_stdout(stdout),
                    self.assertRaisesRegex(
                        SummaryError, "observed result for macos_py310 is invalid"
                    ),
                ):
                    policy.main()
                expected = (
                    ""
                    if mixed_failure or requested == "daily"
                    else (
                        "::notice::cg-macos-capacity/v1 profile=full jobs=macos_py310,macos_py312\n"
                    )
                )
                self.assertEqual(stdout.getvalue(), expected)
