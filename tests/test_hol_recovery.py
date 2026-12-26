"""Bound recovery to a verified compatibility failure and a fresh upstream patch."""

import hashlib
import io
import json
import os
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

from tests.test_hol_fast_forward import (
    BASE,
    CANDIDATE,
    ENDPOINT,
    HEAD,
    MERGE,
    REPO,
    check_data,
    pull,
)
from tools.validation import hol_fast_forward as ff
from tools.validation import hol_recovery as recovery
from tools.validation.hol_evidence import COMPANION, PAYLOAD, SARIF

ROOT = Path(__file__).resolve().parents[1]
NOW = 1704067200
SHA = "d" * 40


def archive(**change):
    result = dict(
        ruleId="CISCO-SCANNER-UNAVAILABLE",
        level="note",
        message={
            "text": "CelRuntimeUnavailable: failed to start cel-go helper example: [Errno 1] Operation not permitted"
        },
    )
    result.update(change.get("result", {}))
    sarif = {
        "version": "2.1.0",
        "runs": [
            dict(
                tool={"driver": {"name": "plugin-scanner", "version": "3.62.0"}},
                results=[result] + change.get("extra", []),
            )
        ],
    }
    counts = dict(critical=0, high=0, medium=0, low=1, info=0)
    payload = dict(
        sourceSha=MERGE,
        sourceRepository=ff.REPOSITORY,
        scannerVersion="3.62.0",
        score=95,
        grade="A",
        findings=counts,
    )
    payload.update(change.get("payload", {}))
    data = {SARIF: json.dumps(sarif).encode(), PAYLOAD: json.dumps(payload).encode()}
    reports = {
        k: dict(status="validated", bytes=len(v), sha256=hashlib.sha256(v).hexdigest())
        for k, v in data.items()
    }
    doc = dict(
        schema="hol-repository-evidence/v1",
        status="failed",
        diagnostics=["scanner_not_successful"],
        scanner_version="3.62.0",
        source_repository=ff.REPOSITORY,
        source_commit=MERGE,
        workflow_source_commit=MERGE,
        reports=reports,
    )
    doc.update(change.get("doc", {}))
    data[COMPANION] = json.dumps(doc).encode()
    data.update(change.get("files", {}))
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for k, v in data.items():
            z.writestr(k, v)
    return buf.getvalue()


class Reports(unittest.TestCase):
    def test_original_signature(self):
        recovery.validate_archive(archive(), MERGE)

    def test_fail_closed(self):
        for change in (
            dict(result=dict(ruleId="OTHER")),
            dict(result=dict(locations=[{}])),
            dict(result=dict(message={"text": "Operation not permitted"})),
            dict(result=dict(level="error")),
            dict(extra=[dict(level="error")]),
            dict(payload=dict(score=79)),
            dict(payload=dict(sourceSha=HEAD)),
            dict(payload=dict(scannerVersion="3.63.0")),
            dict(
                payload=dict(findings=dict(critical=0, high=1, medium=0, low=0, info=0))
            ),
            dict(doc=dict(status="passed")),
            dict(doc=dict(diagnostics=["missing"])),
            dict(doc=dict(workflow_source_commit=BASE)),
            dict(files={"../file": b""}),
            dict(files={SARIF: b"{}"}),
            dict(files={SARIF: b"x" * 1100000}),
        ):
            with self.subTest(keys=change.keys()), self.assertRaises(ff.Ineligible):
                recovery.validate_archive(archive(**change), MERGE)


class Gate(unittest.TestCase):
    def setUp(self):
        self.data = check_data()
        self.scan = next(
            v["workflow_runs"][0]
            for v in self.data.values()
            if "workflow_runs" in v and v["workflow_runs"][0]["id"] == 2
        )
        self.scan.update(
            conclusion="failure", updated_at="2023-12-31T23:59:00Z", run_attempt=1
        )
        self.job = dict(
            name="scan",
            id=100,
            conclusion="failure",
            steps=[
                dict(name=n, conclusion="failure")
                for n in (
                    "HOL Plugin Scanner",
                    "Bind retained reports to checkout identity",
                )
            ],
        )
        self.item = self.data[f"{ENDPOINT}/actions/runs/2/artifacts?per_page=100"][
            "artifacts"
        ][0]
        self.item.update(id=42, size_in_bytes=1000)
        self.annotations = [
            dict(annotation_level="failure", message=m)
            for m in ("Process completed with exit code 1.", recovery.LOCATION_ERROR)
        ]
        self.release = dict(tag_name="v1.2.819", draft=False, prerelease=False)
        self.pr = pull()
        self.data.update(
            {
                ENDPOINT: REPO,
                f"{ENDPOINT}/pulls?state=open&base=main&per_page=100": [self.pr],
                f"{ENDPOINT}/pulls/36": self.pr,
                f"{ENDPOINT}/git/ref/heads/main": {"object": {"sha": BASE}},
                f"{ENDPOINT}/actions/runs/2/attempts/1/jobs?per_page=100": {
                    "jobs": [self.job]
                },
                f"{ENDPOINT}/check-runs/100/annotations?per_page=100": self.annotations,
                f"repos/{ff.UPSTREAM_ACTION}/releases/latest": self.release,
                f"repos/{ff.UPSTREAM_ACTION}/commits/v1.2.819": {"sha": SHA},
            }
        )
        self.env = dict(
            GITHUB_STEP_SUMMARY="",
            GITHUB_SHA=BASE,
            GITHUB_REF="refs/heads/main",
            GITHUB_REPOSITORY=ff.REPOSITORY,
            GITHUB_EVENT_NAME="schedule",
            GITHUB_RUN_ATTEMPT="1",
        )
        for ctx in (
            patch.dict(os.environ, self.env),
            patch.object(ff, "api", side_effect=self.data.__getitem__),
            patch.object(ff, "verify_commit", return_value=HEAD),
            patch.object(ff, "command", side_effect=self.command),
            patch.object(recovery.time, "time", return_value=NOW),
        ):
            ctx.start()
            self.addCleanup(ctx.stop)

    def command(self, *args, **kwargs):
        if args == ("git", "rev-parse", "HEAD"):
            return BASE.encode()
        self.assertEqual(args, ("gh", "api", f"{ENDPOINT}/actions/artifacts/42/zip"))
        return archive()

    def test_only_same_series_and_fresh_complete_proof(self):
        decision = recovery.inspect()
        self.assertIn("1.2.819", decision)
        ff.verify_commit.assert_called_once_with(CANDIDATE, ENDPOINT)
        for obj, key, bad in [
            (self.scan, "status", "in_progress"),
            (self.scan, "conclusion", "cancelled"),
            (self.scan, "updated_at", "2023-11-01T00:00:00Z"),
            (self.scan, "head_sha", BASE),
            (self.scan, "updated_at", "2024-01-02T00:00:00Z"),
            (self.pr, "commits", 2),
            (self.pr["user"], "id", 99),
            (self.pr["head"], "repo", {"id": 99}),
            (
                self.pr["head"],
                "ref",
                "dependabot/github_actions/actions/create-github-app-token-3.5.0",
            ),
            (self.pr["base"], "sha", MERGE),
            (self.job, "conclusion", "success"),
            (self.job, "steps", []),
            (self.item, "expired", True),
            (self.item, "size_in_bytes", 99999999),
            (self.item, "name", "hol-scan-evidence-" + BASE),
            (self.annotations[1], "message", "other failure"),
            (self.release, "draft", True),
            (self.release, "prerelease", True),
            *[
                (self.release, "tag_name", v)
                for v in (
                    "v1.2.817",
                    "v1.2.816",
                    "v2.2.819",
                    "v1.3.819",
                    "v1.2.820-rc",
                    "v1.2.819\n",
                )
            ],
        ]:
            with (
                self.subTest(key=key, bad=bad),
                patch.dict(obj, {key: bad}),
                self.assertRaises(ff.Ineligible),
            ):
                recovery.inspect()

    def test_skip_and_dry_run_never_post(self):
        for change in (
            {"GITHUB_RUN_ATTEMPT": "2"},
            {"GITHUB_EVENT_NAME": "workflow_dispatch"},
            {"GITHUB_EVENT_NAME": "pull_request"},
            {"GITHUB_REF": "refs/heads/test"},
            {"GITHUB_REPOSITORY": "other/repo"},
            {"GITHUB_SHA": HEAD},
        ):
            with (
                self.subTest(change=change),
                patch.dict(os.environ, change),
                self.assertRaises(ff.Ineligible),
            ):
                recovery.request(recovery_key="invalid")
        with self.assertRaises(ff.Ineligible):
            recovery.request(recovery_key="a" * 64)
        with (
            patch.object(recovery, "request") as send,
            patch.dict(os.environ, GITHUB_EVENT_NAME="workflow_dispatch"),
        ):
            self.assertEqual(recovery.main([]), 0)
            send.assert_not_called()

    def test_schedule_emits_bound_key_then_only_requests_the_native_job(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "out"
            with patch.dict(os.environ, GITHUB_OUTPUT=str(path)):
                self.assertEqual(recovery.main([]), 0)
            key = path.read_text().strip().removeprefix("key=")
        self.assertEqual(key, recovery.fingerprint(recovery.inspect()))
        original = self.command

        def respond(*args, **kwargs):
            if not kwargs.get("app"):
                return original(*args, **kwargs)
            return json.dumps(
                dict(
                    job_id=42,
                    status="queued",
                    errors=[],
                    target_branch="main",
                    package_ecosystem="github-actions",
                )
            )

        with patch.object(ff, "command", side_effect=respond) as command:
            recovery.request(key)
            posts = [c.args for c in command.call_args_list if c.kwargs.get("app")]
            self.assertEqual(
                posts,
                [
                    (
                        "gh",
                        "api",
                        "--method",
                        "POST",
                        "-H",
                        "X-GitHub-Api-Version: 2026-03-10",
                        ENDPOINT + "/dependabot/updates",
                        "-f",
                        "package_ecosystem=github-actions",
                        "-f",
                        "directory=/",
                        "-f",
                        "target_branch=main",
                    )
                ],
            )
        with patch.dict(
            self.data[f"repos/{ff.UPSTREAM_ACTION}/commits/v1.2.819"], sha=BASE
        ):
            with self.assertRaisesRegex(ff.Ineligible, "changed"):
                recovery.request(key)

    def test_ambiguous_or_changed_results_cannot_authorize_updates(self):
        validation = next(
            v["workflow_runs"][0]
            for v in self.data.values()
            if "workflow_runs" in v and v["workflow_runs"][0]["id"] == 1
        )
        for field in [
            dict(conclusion="failure"),
            dict(status="queued"),
            dict(head_sha=BASE),
        ]:
            with patch.dict(validation, field), self.assertRaises(ff.Ineligible):
                recovery.inspect()
        with patch.dict(self.scan, run_attempt=2), self.assertRaises(ff.Ineligible):
            recovery.inspect()
        self.annotations.append(
            dict(annotation_level="failure", message="other failure")
        )
        with self.assertRaises(ff.Ineligible):
            recovery.inspect()
        self.annotations.pop()
        self.data[f"{ENDPOINT}/pulls?state=open&base=main&per_page=100"].append(self.pr)
        with self.assertRaises(ff.Ineligible):
            recovery.inspect()

    def test_unexpected_response_fails_without_printing_remote_text(self):
        key = recovery.fingerprint(recovery.inspect())
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "summary"
            with (
                patch.dict(os.environ, GITHUB_STEP_SUMMARY=str(path), RECOVERY_KEY=key),
                patch.object(recovery, "inspect", return_value=recovery.inspect()),
                patch.object(
                    ff,
                    "command",
                    return_value=b'{"job_id":1,"errors":["private-data"]}',
                ),
            ):
                self.assertEqual(recovery.main(["--request"]), 1)
            self.assertNotIn("private-data", path.read_text())


class Workflow(unittest.TestCase):
    def test_static_authority_boundary(self):
        root = ROOT / ".github/workflows"
        job = (root / "hol-recovery.yml").read_text()
        self.assertIn("github.event_name == 'schedule'", job)
        self.assertIn("persist-credentials: false", job)
        self.assertNotIn("permission-workflows:", job)
        self.assertNotIn("pull_request_target", job)
        self.assertNotIn("HOL_APP_TOKEN", job.split("  refresh:")[0])
        self.assertIn("github.run_attempt == 1", job)
        workflow = (root / "hol-fast-forward.yml").read_text()
        notice, gate = workflow.split("  fast-forward:\n")
        self.assertIn("permissions: {}", notice)
        self.assertNotIn("secrets.", notice)
        self.assertIn("github.event.workflow_run.conclusion == 'success'", gate)
        self.assertNotIn(
            "contents: write", job.replace("permission-contents: write", "")
        )
        self.assertIn(
            "manual review", (root / "validation-shadow.yml").read_text().lower()
        )
        with self.assertRaises(ff.Ineligible):
            ff.branch_policy(
                "dependabot/github_actions/actions/create-github-app-token-3.5.0"
            )

    def test_summary_for_unfinished_checks(self):
        data = check_data()
        next(iter(data.values()))["workflow_runs"][0].update(
            status="queued", conclusion=None
        )
        with (
            tempfile.TemporaryDirectory() as folder,
            patch.object(ff, "api", side_effect=data.__getitem__),
        ):
            path = Path(folder) / "summary"
            with patch.dict(os.environ, GITHUB_STEP_SUMMARY=str(path)):
                with self.assertRaisesRegex(ff.Ineligible, "waiting") as caught:
                    ff.verify_checks(CANDIDATE, ENDPOINT, REPO["id"])
                ff.summary("Skipped", str(caught.exception))
                self.assertIn("waiting", path.read_text())
