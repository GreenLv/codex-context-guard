"""Simulate the GitHub run lifecycle without credentials, requests or sleeps."""

import copy
import subprocess
import unittest
from pathlib import Path

from tests.test_macos_capacity import attempt_fixture
from tools.validation import macos_retry as retry

LANE = "macos_py312"
SOURCE = "actions/runs/21"
REPO = {"full_name": retry.REPO, "id": 42, "default_branch": "main"}


class Service:
    def __init__(self, failures=4):
        self.clock = 0
        self.failures = failures
        self.posts = []
        self.run = {
            "id": 21,
            "name": "Candidate CI",
            "workflow_id": 23,
            "path": retry.CANDIDATE,
            "repository": REPO,
            "head_repository": REPO,
            "actor": {"login": "GreenLv", "id": 5},
            "event": "push",
            "head_branch": "main",
            "head_sha": "a" * 40,
            "run_attempt": 1,
            "updated_at": "1970-01-01T00:00:00Z",
            "status": "completed",
            "conclusion": "failure",
        }
        self.event = {
            "action": "completed",
            "repository": REPO,
            "workflow_run": copy.deepcopy(self.run),
        }
        self.ref = {"ref": "refs/heads/main", "object": {"sha": "a" * 40}}
        self.latest = 21
        self.state = "active"
        self.effect = "ok"

    def sleep(self, seconds):
        self.clock += seconds

    def request(self, path, post=False):
        n = self.run["run_attempt"]
        if post:
            assert path == SOURCE + "/rerun-failed-jobs"
            self.posts.append(n)
            if self.effect == "timeout":
                raise subprocess.TimeoutExpired("gh", 20)
            if self.effect == "no change":
                return
            self.run.update(
                run_attempt=n + 1,
                triggering_actor={
                    "login": "operator"
                    if self.effect == "manual"
                    else "github-actions[bot]"
                },
            )
            if n == self.failures:
                self.run["conclusion"] = "success"
            if self.effect == "cancel":
                self.run["conclusion"] = "cancelled"
            if self.effect == "running":
                self.run["status"] = "in_progress"
        elif path == SOURCE:
            return copy.deepcopy(self.run)
        elif path == f"{SOURCE}/attempts/{n}/jobs?per_page=100":
            _, jobs, self.notes, _ = attempt_fixture(
                "daily", {LANE} if n <= self.failures else set(), self.run["event"]
            )
            for job in jobs.values():
                job.update(
                    run_id=21,
                    run_attempt=n,
                    started_at=str(n) if self.effect != "stale job" else "1",
                )
            if self.effect == "mixed":
                jobs["static"]["conclusion"] = "failure"
            return {"total_count": len(jobs), "jobs": list(jobs.values())}
        elif path == "actions/workflows/macos-retry.yml":
            return {"path": retry.OBSERVER, "state": self.state}
        elif path == "actions/workflows/ci.yml":
            return {"path": retry.CANDIDATE, "state": "active", "id": 23}
        elif path == "actions/workflows/ci.yml/runs?branch=main&per_page=1":
            return {"workflow_runs": [{"id": self.latest}]}
        elif path == "git/ref/heads/main":
            if self.effect == "race":
                self.run["run_attempt"] += 1
            if self.effect == "expired":
                self.clock += retry.BUDGET
            return self.ref
        elif path == "git/matching-refs/tags/main":
            return [{}] if self.effect == "tag" else []
        elif path.startswith("check-runs/"):
            return self.notes[int(path.split("/")[1])]
        else:
            raise AssertionError(path)

    def follow(self):
        retry.watch(
            self.event, request=self.request, now=lambda: self.clock, sleep=self.sleep
        )


class ControllerTests(unittest.TestCase):
    def test_four_retries_across_one_observer(self):
        for trigger in ("push", "workflow_dispatch"):
            service = Service()
            service.run["event"] = service.event["workflow_run"]["event"] = trigger
            service.follow()
            self.assertEqual(service.posts, [1, 2, 3, 4])

    def test_limit_even_if_every_attempt_needs_a_runner(self):
        service = Service(6)
        with self.assertRaisesRegex(retry.Stop, "limit"):
            service.follow()
        self.assertEqual(service.posts, [1, 2, 3, 4, 5])

    def test_stale_ambiguous_or_mixed_never_writes(self):
        for change in (
            "other branch",
            "duplicate",
            "superseded",
            "moved",
            "disabled",
            "race",
            "expired",
            "mixed",
            "tag",
            "fork",
            "actor",
            "other workflow",
            "pr",
            "cancelled",
            "rerun",
        ):
            with self.subTest(change=change):
                service = Service()
                service.effect = change
                event = service.event["workflow_run"]
                if change == "other branch":
                    event["head_branch"] = service.run["head_branch"] = "other"
                if change == "duplicate":
                    service.run["run_attempt"] = 2
                if change == "rerun":
                    event["run_attempt"] = 2
                if change == "superseded":
                    service.latest = 22
                if change == "moved":
                    service.ref["object"]["sha"] = "b" * 40
                if change == "disabled":
                    service.state = "disabled_manually"
                if change in {"tag", "actor"}:
                    service.run["event"] = event["event"] = "workflow_dispatch"
                if change == "actor":
                    event["actor"]["login"] = "someone"
                if change == "fork":
                    event["head_repository"]["id"] = 99
                if change == "other workflow":
                    event["path"] = "other"
                if change == "pr":
                    event["event"] = "pull_request"
                if change == "cancelled":
                    event["conclusion"] = "cancelled"
                with self.assertRaises((retry.Stop, ValueError)):
                    service.follow()
                self.assertEqual(service.posts, [])

    def test_ambiguous_response_cancel_and_intervention_stop_after_one_post(self):
        for effect in (
            "timeout",
            "no change",
            "manual",
            "running",
            "stale job",
            "cancel",
        ):
            with self.subTest(effect=effect):
                service = Service()
                service.effect = effect
                with self.assertRaises(retry.Stop):
                    service.follow()
                self.assertEqual(service.posts, [1])
                self.assertLessEqual(service.clock, 7200)

    def test_workflow_uses_only_trusted_code(self):
        root = Path(__file__).resolve().parents[1]
        workflow = (root / retry.OBSERVER).read_text(encoding="utf-8")
        for fragment in (
            "workflows: [Candidate CI]",
            "types: [completed]",
            "github.run_attempt == 1",
            "github.event.workflow_run.run_attempt == 1",
            "vars.CG_MACOS_RETRY == 'enabled'",
            "group: macos-capacity-${{ github.event.workflow_run.id }}",
            "cancel-in-progress: false",
            "ref: refs/heads/main",
            'run: test "$(git rev-parse HEAD)" = "$GITHUB_SHA"',
            "persist-credentials: false",
            "actions: write",
            "checks: read",
            "contents: read",
            "run: python3 -m tools.validation.macos_retry",
        ):
            self.assertIn(fragment, workflow)
        self.assertLess(
            workflow.index("git rev-parse HEAD"), workflow.index("GH_TOKEN:")
        )
        self.assertEqual(workflow.count(": write"), 1)
        self.assertEqual(workflow.count("uses:"), 1)
        self.assertEqual(workflow.count("run: python"), 1)
        for forbidden in (
            "secrets.",
            "pull_request_target",
            "head_branch",
            "head_sha",
            "download-artifact",
        ):
            self.assertNotIn(forbidden, workflow)
        self.assertNotIn(
            "actions: write", (root / retry.CANDIDATE).read_text(encoding="utf-8")
        )
