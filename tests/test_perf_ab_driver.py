#!/usr/bin/env python3
"""Negative controls for the formal A/B performance driver.

Each test drives perf_ab.py through a failure schedule (no-op Hook, malformed
output, child failure, semantic failure, timeout, seed failure, absent
identity, interrupted batch) and asserts the driver records the failure in
raw rows, blocks acceptance, exits nonzero, and preserves the partial report.
"""

from __future__ import annotations

import io
import json
import os
import shlex
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

REPO_ROOT = Path(__file__).resolve().parents[1]
DRIVER = REPO_ROOT / "tools" / "validation" / "perf_ab.py"
BASELINE = REPO_ROOT.parent / "codex-context-guard"  # placeholder; overridden below


def shell_output(value: str) -> str:
    """Emit the same fixture bytes through the driver's actual shell."""
    if sys.platform == "win32":
        return "Write-Output '" + value.replace("'", "''") + "'"
    return "printf '%s\\n' " + shlex.quote(value)


def fixture_python_command(executable: str, script: str, *, windows: bool) -> str:
    """Invoke a fixture through the same shell family as run_event."""
    if windows:
        def quote(value):
            return "'" + value.replace("'", "''") + "'"
        return f"& {quote(executable)} {quote(script)}"
    return 'exec ' + shlex.quote(executable) + ' ' + shlex.quote(script)


def run_driver(args: list[str]) -> tuple[int, dict | None, str]:
    completed = subprocess.run(
        [sys.executable, str(DRIVER), *args],
        capture_output=True, text=True, timeout=600, cwd=str(REPO_ROOT))
    try:
        report = json.loads(Path(args[args.index("--out)") + 1]).read_text()) \
            if "--out)" in args else None
    except (ValueError, OSError, json.JSONDecodeError):
        report = None
    return completed.returncode, report, completed.stderr


class PerfDriverNegativeTests(unittest.TestCase):
    maxDiff = None

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.work = Path(self.tmp.name)
        self.baseline = REPO_ROOT.parent / "cg-baseline-perf"
        if not self.baseline.is_dir():
            self.baseline = REPO_ROOT  # any tree with hooks.json works for overrides

    def tearDown(self):
        self.tmp.cleanup()

    def drive(self, cells: str, wrapper: str, *, extra: list[str] | None = None,
              baseline: Path | None = None) -> tuple[int, dict, int]:
        out = self.work / f"result-{abs(hash((cells, wrapper, str(extra))))}.json"
        args = [
            "--baseline", str(baseline or self.baseline),
            "--candidate", str(REPO_ROOT),
            "--attempts", "1", "--cells", cells,
            "--out", str(out),
            "--wrapper-override", wrapper,
        ]
        args.extend(extra or [])
        completed = subprocess.run(
            [sys.executable, str(DRIVER), *args],
            capture_output=True, text=True, timeout=600, cwd=str(REPO_ROOT))
        self.assertTrue(out.is_file(), f"report not persisted: {completed.stderr[-400:]}")
        report = json.loads(out.read_text(encoding="utf-8"))
        return completed.returncode, report, completed.stderr

    def test_noop_hook_fails_posttool_semantics(self):
        code, report, _ = self.drive("posttool_active", shell_output("{}"))
        self.assertEqual(code, 1)
        self.assertFalse(report["accepted"])
        rows = report["cells"]["posttool_active"]["sides"]["baseline"]["raw_rows"]
        self.assertTrue(all(r.get("assertion") != "ok" for r in rows))

    def test_malformed_output_is_recorded(self):
        code, report, _ = self.drive("user_prompt_active", shell_output("not-json"))
        self.assertEqual(code, 1)
        rows = report["cells"]["user_prompt_active"]["sides"]["candidate"]["raw_rows"]
        self.assertEqual(rows[0].get("assertion"), "stdout_not_json")

    def test_child_failure_is_retained_and_blocks(self):
        code, report, _ = self.drive("pretool_safe", "exit 3")
        self.assertEqual(code, 1)
        rows = report["cells"]["pretool_safe"]["sides"]["baseline"]["raw_rows"]
        self.assertEqual(rows[0]["outcome_class"], "failed")
        self.assertEqual(rows[0]["returncode"], 3)
        self.assertFalse(report["accepted"])

    def test_timeout_is_censored_and_blocks(self):
        code, report, _ = self.drive(
            "pretool_safe", "Start-Sleep -Seconds 8" if sys.platform == "win32" else "sleep 8", extra=["--timeout", "1"])
        self.assertEqual(code, 1)
        rows = report["cells"]["pretool_safe"]["sides"]["baseline"]["raw_rows"]
        self.assertEqual(rows[0]["outcome_class"], "timeout")
        summary = report["cells"]["pretool_safe"]["sides"]["baseline"]["summary"]
        self.assertEqual(summary["timeouts"], 1)
        self.assertEqual(summary["success_p95"], None)

    def test_semantic_success_but_wrong_persisted_state_fails(self):
        # A wrapper that prints the right object for the wrong reason:
        # posttool prints {} (valid JSON) — the evidence oracle must fail it.
        code, report, _ = self.drive("posttool_active", shell_output('{"continue": true}'))
        self.assertEqual(code, 1)
        rows = report["cells"]["posttool_active"]["sides"]["candidate"]["raw_rows"]
        self.assertNotEqual(rows[0].get("assertion"), "ok")

    def test_seed_failure_is_recorded_and_blocks(self):
        empty = self.work / "empty-tree"
        (empty / "hooks").mkdir(parents=True)
        (empty / "hooks" / "hooks.json").write_text(json.dumps({"hooks": {}}))
        code, report, _ = self.drive("posttool_active", shell_output("{}"),
                                     extra=["--candidate", str(empty)])
        self.assertEqual(code, 1)
        rows = report["cells"]["posttool_active"]["sides"]["candidate"]["raw_rows"]
        self.assertEqual(rows[0]["outcome_class"], "seed_failed")

    def test_absent_identity_blocks_formal(self):
        empty = self.work / "identity-empty"
        empty.mkdir()
        out = self.work / "formal-blocked.json"
        completed = subprocess.run(
            [sys.executable, str(DRIVER), "--baseline", str(empty),
             "--candidate", str(empty), "--attempts", "20", "--formal",
             "--cells", "pretool_safe", "--out", str(out)],
            capture_output=True, text=True, timeout=120, cwd=str(REPO_ROOT))
        self.assertEqual(completed.returncode, 2)
        self.assertIn("identities", completed.stderr)

    def test_formal_refuses_wrapper_override(self):
        out = self.work / "formal-override.json"
        completed = subprocess.run(
            [sys.executable, str(DRIVER), "--baseline", str(REPO_ROOT),
             "--candidate", str(REPO_ROOT), "--attempts", "20", "--formal",
             "--cells", "pretool_safe", "--out", str(out),
             "--wrapper-override", shell_output("{}")],
            capture_output=True, text=True, timeout=120, cwd=str(REPO_ROOT))
        self.assertEqual(completed.returncode, 2)
        self.assertIn("negative-testing only", completed.stderr)

    def test_interrupted_batch_persists_partial_report(self):
        # A wrapper that fails on the second scheduled run aborts nothing:
        # the driver must persist rows incrementally; simulate a hard driver
        # error by pointing --out into a path whose parent is removed later is
        # not observable — instead assert incremental persistence directly by
        # checking the report exists and parses after a batch with failures.
        code, report, _ = self.drive(
            "pretool_safe,posttool_active", "exit 1")
        self.assertEqual(code, 1)
        self.assertIn("pretool_safe", report["cells"])
        self.assertIn("posttool_active", report["cells"])
        self.assertFalse(report["accepted"])

    def test_subagent_oracle_requires_matching_agent_and_status(self):
        sys.path.insert(0, str(REPO_ROOT / "tools" / "validation"))
        import perf_ab

        state_dir = perf_ab.payload_state_dir(self.work, "agent-oracle")
        state_dir.mkdir(parents=True, exist_ok=True)
        for cell, status in [("subagent_start", "running"), ("subagent_events", "stopped")]:
            for agent_id, actual_status, accepted in [
                ("perf-agent", status, True),
                ("wrong-agent", status, False),
                ("perf-agent", "pending", False),
            ]:
                with self.subTest(cell=cell, agent_id=agent_id, status=actual_status):
                    (state_dir / "state.json").write_text(json.dumps({
                        "agents": [{"agent_id": agent_id, "status": actual_status}]}))
                    row = {"returncode": 0}
                    perf_ab.check_semantics(cell, row, self.work, b"{}",
                                            {"session": "agent-oracle"})
                    self.assertEqual(row["assertion"] == "ok", accepted)

    def test_nearest_rank_uses_ceil(self):
        sys.path.insert(0, str(REPO_ROOT / "tools" / "validation"))
        import perf_ab

        self.assertEqual(perf_ab.nearest_rank([1, 2, 3, 4], 95), 4)
        self.assertEqual(perf_ab.nearest_rank([1, 2, 3], 95), 3)
        self.assertEqual(perf_ab.nearest_rank([5], 95), 5)
        self.assertIsNone(perf_ab.nearest_rank([], 95))
        # Non-integral rank: n=7, p=50 -> ceil(3.5)-1 = 3 (0-based).
        self.assertEqual(perf_ab.nearest_rank(list(range(1, 8)), 50), 4)

    def test_r3_invalid_selection_and_attempts_refused(self):
        for cells, attempts, formal in [("", "1", False), ("unknown", "1", False),
                                       ("pretool_safe,pretool_safe", "1", False),
                                       ("pretool_safe", "0", False),
                                       ("memory_stop,stop_s1", "20", True)]:
            with self.subTest(cells=cells, attempts=attempts):
                proc = subprocess.run([sys.executable, str(DRIVER), "--baseline", str(REPO_ROOT),
                                       "--candidate", str(REPO_ROOT), "--cells", cells,
                                       "--attempts", attempts, "--out", str(self.work / "invalid.json")]
                                      + (["--formal"] if formal else []), capture_output=True)
                self.assertEqual(proc.returncode, 2)
                self.assertFalse((self.work / "invalid.json").exists())

    def test_r3_unwitnessed_interruption_persists_started_attempt_and_retains_home(self):
        sys.path.insert(0, str(REPO_ROOT / "tools/validation"))
        import perf_ab
        out = self.work / "interrupted.json"
        homes = []
        def interrupt(_tree, data_dir, _session):
            homes.append(data_dir.parent)
            saved = json.loads(out.read_text())
            self.assertEqual(saved["cells"]["posttool_active"]["sides"]["baseline"]
                             ["raw_rows"][0]["outcome_class"], "started")
            raise KeyboardInterrupt()
        argv = ["perf_ab", "--baseline", str(REPO_ROOT), "--candidate", str(REPO_ROOT),
                "--attempts", "1", "--cells", "posttool_active", "--out", str(out)]
        with patch.object(sys, "argv", argv), patch.object(perf_ab, "seed_active_session", interrupt):
            self.assertEqual(perf_ab.main(), 1)
        self.assertFalse(json.loads(out.read_text())["accepted"])
        self.assertTrue(homes)
        # A mocked seed interruption has no owned-process cleanup witness.
        self.assertTrue(all(home.exists() for home in homes))
        self.assertTrue(json.loads(out.read_text())["cells"]["posttool_active"]
                        ["sides"]["baseline"]["raw_rows"][0]["retain_home"])

    def test_r3_wrong_command_evidence_cannot_satisfy_lifecycle_count(self):
        sys.path.insert(0, str(REPO_ROOT / "tools/validation"))
        import perf_ab
        directory = self.work / "sessions-v2/perf-life"
        directory.mkdir(parents=True)
        state = {"evidence": [{"id": "E0001", "tool": "bash", "outcome": "success",
                               "summary": "input={'command': 'echo wrong'}; response={'stdout': 'echo wrong'}",
                               "core_call_seq": 1, "core_result_seq": 2}]}
        (directory / "state.json").write_text(json.dumps(state))
        row = {"error": None, "returncode": 0}
        perf_ab.check_semantics("lifecycle_matched", row, self.work, b"{}",
                                {"kind": "post", "session": "perf-life", "pair": 0,
                                 "command": "echo pair-0", "evidence_after": 1})
        self.assertEqual(row["assertion"], "lifecycle_evidence_association_failed")

    def test_r3_session_end_uses_three_second_deadline(self):
        sys.path.insert(0, str(REPO_ROOT / "tools/validation"))
        import perf_ab
        out = self.work / "deadline.json"
        deadlines = []
        def run(_wrapper, _tree, _cell, _spec, _data, timeout):
            deadlines.append(timeout)
            return {"outcome_class": "completed", "assertion": "ok", "elapsed": 0.1}
        argv = ["perf_ab", "--baseline", str(REPO_ROOT), "--candidate", str(REPO_ROOT),
                "--attempts", "1", "--cells", "session_end", "--out", str(out)]
        with patch.object(sys, "argv", argv), patch.object(perf_ab, "seed_active_session"), \
             patch.object(perf_ab, "_session_end_worker_mode", return_value="disabled"), \
             patch.object(perf_ab, "run_standard_attempt", run):
            self.assertEqual(perf_ab.main(), 0)
        self.assertEqual(deadlines, [3.0, 3.0])

    def test_r3_special_cells_execute_and_failure_blocks(self):
        sys.path.insert(0, str(REPO_ROOT / "tools/validation"))
        import perf_ab
        out = self.work / "special.json"
        argv = ["perf_ab", "--baseline", str(REPO_ROOT), "--candidate", str(REPO_ROOT),
                "--attempts", "1", "--cells", "memory_stop,stop_s1", "--out", str(out)]
        failed = {"outcome_class": "failed", "assertion": "wrong", "elapsed": 0.1}
        with patch.object(sys, "argv", argv), \
             patch.object(perf_ab, "run_memory_attempt", return_value=failed) as memory, \
             patch.object(perf_ab, "run_stop_cell", return_value=failed) as stop:
            self.assertEqual(perf_ab.main(), 1)
        self.assertEqual(memory.call_count, 2)
        self.assertEqual(stop.call_count, 2)
        self.assertFalse(json.loads(out.read_text())["accepted"])


class PerfReportPublicationTests(unittest.TestCase):
    """Exercise the actual publisher without launching performance samples."""

    def setUp(self):
        sys.path.insert(0, str(REPO_ROOT / "tools/validation"))
        import perf_ab
        self.driver = perf_ab
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / "证据 checkpoint.json"
        self.partial = self.path.with_name(self.path.name + ".partial")
        self.report = {"accepted": False, "rows": [{"error": "原始错误"}]}
        self.expected = json.dumps(self.report, indent=2, ensure_ascii=False) + "\n"

    @staticmethod
    def windows_error(code):
        error = PermissionError("synthetic publication conflict")
        error.winerror = code
        return error

    def clock(self):
        now, sleeps = [0.0], []
        def sleep(seconds):
            self.assertGreater(seconds, 0)
            sleeps.append(seconds)
            now[0] += seconds
            self.assertLessEqual(len(sleeps), 30, "retry window did not terminate")
        return now, sleeps, sleep

    def test_first_publish_and_unicode_replacement_need_no_sleep(self):
        for existing in (False, True):
            with self.subTest(existing=existing):
                if existing:
                    self.path.write_text("old", encoding="utf-8")
                with patch.object(sys, "platform", "win32"), \
                     patch.object(self.driver.time, "sleep") as sleep:
                    self.driver.write_report(self.path, self.report)
                sleep.assert_not_called()
                self.assertEqual(self.path.read_text(encoding="utf-8"), self.expected)
                self.assertFalse(self.partial.exists())

    def test_cp1252_default_control_fails_but_publisher_emits_utf8_bytes(self):
        # Patch Path.open: Python 3.10 caches io.open in its path accessor.
        actual_open = Path.open
        def cp1252_open(file, mode="r", buffering=-1, encoding=None, *args, **kwargs):
            if "b" not in mode and encoding in (None, "locale"):
                encoding = "cp1252"
            return actual_open(file, mode, buffering, encoding, *args, **kwargs)
        with patch.object(io, "text_encoding", side_effect=lambda encoding, *_: (
                    "locale" if encoding is None else encoding)), \
             patch.object(Path, "open", new=cp1252_open):
            # Exercise real encoding/bytes, not a mock that merely records kwargs.
            with self.assertRaises(UnicodeEncodeError):
                self.partial.write_text(self.expected)
            self.driver.write_report(self.path, self.report)
        self.assertEqual(self.path.read_bytes(), self.expected.replace("\n", os.linesep).encode("utf-8"))
        self.assertEqual(json.loads(self.path.read_bytes()), self.report)
        self.assertFalse(self.partial.exists())

    def test_each_windows_conflict_recovers_without_rewriting_partial(self):
        for code in (5, 32, 33):
            with self.subTest(winerror=code):
                self.path.write_text("old", encoding="utf-8")
                now, sleeps, sleep = self.clock()
                actual_replace = self.driver.os.replace
                actual_write = Path.write_text
                attempts, writes = [], []
                def write(path, text, *args, **kwargs):
                    writes.append(path)
                    return actual_write(path, text, *args, **kwargs)
                def replace(source, destination):
                    self.assertEqual(self.path.read_text(encoding="utf-8"), "old")
                    self.assertEqual(source, self.partial)
                    self.assertEqual(destination, self.path)
                    self.assertEqual(self.partial.read_text(encoding="utf-8"), self.expected)
                    attempts.append(now[0])
                    if len(attempts) < 3:
                        raise self.windows_error(code)
                    return actual_replace(source, destination)
                with patch.object(sys, "platform", "win32"), \
                     patch.object(self.driver.time, "monotonic", side_effect=lambda: now[0]), \
                     patch.object(self.driver.time, "sleep", side_effect=sleep), \
                     patch.object(self.driver.os, "replace", side_effect=replace), \
                     patch.object(Path, "write_text", autospec=True, side_effect=write):
                    self.driver.write_report(self.path, self.report)
                self.assertEqual(attempts[0], 0)
                self.assertEqual(len(attempts), 3)
                self.assertEqual(writes, [self.partial])
                self.assertEqual(len(sleeps), 2)
                self.assertEqual(self.path.read_text(encoding="utf-8"), self.expected)
                self.assertFalse(self.partial.exists())

    def test_persistent_windows_conflict_exhausts_one_window_and_keeps_files(self):
        for code in (5, 32, 33):
            with self.subTest(winerror=code):
                self.path.write_text("old", encoding="utf-8")
                now, sleeps, sleep = self.clock()
                errors = []
                def replace(_source, _destination):
                    error = self.windows_error(code)
                    errors.append(error)
                    raise error
                with patch.object(sys, "platform", "win32"), \
                     patch.object(self.driver.time, "monotonic", side_effect=lambda: now[0]), \
                     patch.object(self.driver.time, "sleep", side_effect=sleep), \
                     patch.object(self.driver.os, "replace", side_effect=replace):
                    with self.assertRaises(PermissionError) as caught:
                        self.driver.write_report(self.path, self.report)
                self.assertIs(caught.exception, errors[-1])
                self.assertEqual(caught.exception.winerror, code)
                self.assertGreater(len(errors), 1)
                self.assertAlmostEqual(sum(sleeps), 0.5)
                self.assertLessEqual(now[0], 0.5)
                self.assertEqual(self.path.read_text(encoding="utf-8"), "old")
                self.assertEqual(self.partial.read_text(encoding="utf-8"), self.expected)

    def test_sleep_is_clipped_and_no_attempt_starts_at_deadline(self):
        now, sleeps, sleep = self.clock()
        error = self.windows_error(5)
        def replace(_source, _destination):
            now[0] = 0.495
            raise error
        with patch.object(sys, "platform", "win32"), \
             patch.object(self.driver.time, "monotonic", side_effect=lambda: now[0]), \
             patch.object(self.driver.time, "sleep", side_effect=sleep), \
             patch.object(self.driver.os, "replace", side_effect=replace) as attempted:
            with self.assertRaises(PermissionError) as caught:
                self.driver.write_report(self.path, self.report)
        self.assertIs(caught.exception, error)
        self.assertEqual(attempted.call_count, 1)
        self.assertEqual(len(sleeps), 1)
        self.assertAlmostEqual(sleeps[0], 0.005)
        self.assertFalse(self.path.exists())
        self.assertEqual(self.partial.read_text(encoding="utf-8"), self.expected)

    def test_nonwindows_never_retries_even_with_windows_codes(self):
        for code in (5, 32, 33):
            with self.subTest(winerror=code):
                error = self.windows_error(code)
                with patch.object(sys, "platform", "darwin"), \
                     patch.object(self.driver.time, "sleep") as sleep, \
                     patch.object(self.driver.time, "monotonic") as monotonic, \
                     patch.object(self.driver.os, "replace", side_effect=error) as replace:
                    with self.assertRaises(PermissionError) as caught:
                        self.driver.write_report(self.path, self.report)
                self.assertIs(caught.exception, error)
                self.assertEqual(replace.call_count, 1)
                sleep.assert_not_called()
                monotonic.assert_not_called()

    def test_other_replace_errors_and_errno_alone_propagate_immediately(self):
        errors = [self.windows_error(6), PermissionError(13, "not a Win32 code"),
                  OSError("unclassified replacement failure")]
        for error in errors:
            with self.subTest(error=type(error).__name__, winerror=getattr(error, "winerror", None)):
                with patch.object(sys, "platform", "win32"), \
                     patch.object(self.driver.time, "sleep") as sleep, \
                     patch.object(self.driver.os, "replace", side_effect=error) as replace:
                    with self.assertRaises(OSError) as caught:
                        self.driver.write_report(self.path, self.report)
                self.assertIs(caught.exception, error)
                self.assertEqual(replace.call_count, 1)
                sleep.assert_not_called()

    def test_partial_write_error_is_not_a_replace_retry(self):
        error = self.windows_error(5)
        with patch.object(sys, "platform", "win32"), \
             patch.object(Path, "write_text", side_effect=error), \
             patch.object(self.driver.time, "sleep") as sleep, \
             patch.object(self.driver.os, "replace") as replace:
            with self.assertRaises(PermissionError) as caught:
                self.driver.write_report(self.path, self.report)
        self.assertIs(caught.exception, error)
        replace.assert_not_called()
        sleep.assert_not_called()

    def test_replace_and_sleep_interruptions_propagate_without_another_attempt(self):
        for interrupt in (KeyboardInterrupt("stop"), SystemExit(7)):
            for during in ("replace", "sleep"):
                with self.subTest(interrupt=type(interrupt).__name__, during=during):
                    with patch.object(sys, "platform", "win32"), \
                         patch.object(self.driver.time, "monotonic", return_value=0), \
                         patch.object(self.driver.os, "replace", side_effect=(
                             interrupt if during == "replace" else self.windows_error(32))) as replace, \
                         patch.object(self.driver.time, "sleep", side_effect=(
                             interrupt if during == "sleep" else None)) as sleep:
                        with self.assertRaises(type(interrupt)) as caught:
                            self.driver.write_report(self.path, self.report)
                    self.assertIs(caught.exception, interrupt)
                    self.assertEqual(replace.call_count, 1)
                    self.assertEqual(sleep.call_count, 1 if during == "sleep" else 0)
                    self.assertEqual(self.partial.read_text(encoding="utf-8"), self.expected)


class PerfDriverLifecycleTests(unittest.TestCase):
    """Whole-command deadlines and control failures never manufacture samples."""

    def setUp(self):
        sys.path.insert(0, str(REPO_ROOT / 'tools/validation'))
        import perf_ab
        self.driver = perf_ab
        self.tmp = tempfile.TemporaryDirectory()
        self.work = Path(self.tmp.name)
        self.retain_unproven_fixture = False

    def tearDown(self):
        if self.retain_unproven_fixture:
            self.tmp._finalizer.detach()
        else:
            self.tmp.cleanup()

    def clock_event(self, creation, execution):
        now, communications = [0.0], []
        driver = self.driver

        class Process:
            args = ['synthetic']
            returncode = 0
            pid = 123456
            stdin = stdout = stderr = None

            def __init__(self, *args, **kwargs):
                now[0] += creation

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def communicate(self, input=None, timeout=None):
                communications.append(timeout)
                if len(communications) > 1:
                    return b'{}', b''
                if timeout is not None and execution > timeout + 1e-12:
                    now[0] += timeout
                    raise subprocess.TimeoutExpired(self.args, timeout, output=b'{}')
                now[0] += execution
                return b'{}', b''

            def poll(self):
                return 0

            def wait(self, timeout=None):
                return 0

            def kill(self):
                pass

        class Owner:
            def __init__(self):
                self.process = Process()

            def close(self, timeout):
                return {'owned_process_exited': True, 'owned_tree_no_running_members': True,
                        'process_group_cleanup_error': None}

        with patch.object(driver.subprocess, 'Popen', Process), \
             patch.object(driver, 'OwnedProcess', create=True) as owned, \
             patch.object(driver, 'observe_natural_completion', return_value={'no_running_members': True}, create=True), \
             patch.object(driver.time, 'perf_counter', side_effect=lambda: now[0]):
            owned.spawn.side_effect = lambda *a, **kw: Owner()
            timing = driver.run_event('synthetic', REPO_ROOT, self.work, b'{}', 3.0)
        outcome = driver.classify_outcome(timing.get('elapsed_raw', timing['elapsed']),
                                          timing['returncode'], timing['error'], 3.0)
        return timing, outcome, communications

    def test_whole_command_startup_is_in_budget(self):
        timing, outcome, calls = self.clock_event(2.8, 0.4)
        self.assertEqual(outcome, 'timeout')
        self.assertLessEqual(calls[0], 0.2 + 1e-10)
        self.assertTrue(timing['process_lifetime']['recovery_complete'])

    def test_whole_command_boundary_controls(self):
        for startup, expected in [(2.59, 'completed'), (2.6, 'completed')]:
            with self.subTest(startup=startup):
                _, outcome, _ = self.clock_event(startup, 0.4)
                self.assertEqual(outcome, expected)

    def test_unrounded_late_return_is_timeout(self):
        timing, _, _ = self.clock_event(0.0, 0.1)
        self.assertEqual(self.driver.classify_outcome(3.00001, 0, None, 3.0), 'timeout')
        self.assertIn('elapsed_raw', timing)

    def test_spawn_exhaustion_does_not_grant_fresh_budget(self):
        _, outcome, calls = self.clock_event(3.1, 0.4)
        self.assertEqual(outcome, 'timeout')
        self.assertTrue(not calls or calls[0] <= 2.0)  # recovery drain only

    def main_run(self, *, attempts=1, fail_fast=False, result=None, cleanup=None, publisher=None,
                 runner=None, cells="pretool_safe", name="driver"):
        out = self.work / (name + ".json")
        argv = ['perf_ab', '--baseline', str(REPO_ROOT), '--candidate', str(REPO_ROOT),
                '--attempts', str(attempts), '--cells', cells, '--out', str(out)]
        if fail_fast:
            argv.append('--fail-fast')
        actual_result = result or {'elapsed': 0.1, 'returncode': 0, 'error': None,
                                  'outcome_class': 'completed', 'assertion': 'ok'}
        from contextlib import ExitStack
        with ExitStack() as stack:
            stack.enter_context(patch.object(sys, 'argv', argv))
            stack.enter_context(patch.object(self.driver, 'load_hasher', return_value=object()))
            stack.enter_context(patch.object(self.driver, 'tree_digest', return_value='fixture'))
            stack.enter_context(patch.object(self.driver, 'source_identities', return_value={}))
            run = stack.enter_context(patch.object(self.driver, 'run_standard_attempt', return_value=actual_result, side_effect=runner))
            if cleanup:
                stack.enter_context(patch.object(self.driver.shutil, 'rmtree', side_effect=cleanup))
            if publisher:
                stack.enter_context(patch.object(self.driver, 'write_report', side_effect=publisher))
            code = self.driver.main()
        return code, json.loads(out.read_text()), run.call_count, out

    def test_fail_fast_keeps_predeclared_40_and_partial_coverage(self):
        bad = {'elapsed': 0.1, 'returncode': 7, 'error': None,
               'outcome_class': 'failed', 'assertion': 'skipped_event_failed'}
        code, report, calls, _ = self.main_run(attempts=40, fail_fast=True, result=bad)
        self.assertEqual((code, calls), (1, 1))
        self.assertEqual(report['predeclared_attempts_per_cell'], 40)
        self.assertEqual(len(report['cells']['pretool_safe']['interleaved_schedule']), 80)
        self.assertFalse(report['coverage_complete'])
        self.assertFalse(report['accepted'])
        self.assertEqual(report['execution_state'], 'stopped')

    def test_cleanup_error_keeps_actual_row_published_before_delete(self):
        observed = []
        def cleanup(home):
            report = json.loads((self.work / 'driver.json').read_text())
            observed.append(report['cells']['pretool_safe']['sides']['baseline']['raw_rows'][0]['outcome_class'])
            raise PermissionError('fixture cleanup failure')
        code, report, calls, _ = self.main_run(cleanup=cleanup)
        self.assertEqual((code, calls), (1, 1))
        self.assertEqual(observed, ['completed'])
        row = report['cells']['pretool_safe']['sides']['baseline']['raw_rows'][0]
        self.assertEqual(row['outcome_class'], 'completed')
        self.assertIn('PermissionError', row['home_cleanup']['error'])
        self.assertFalse(report['accepted'])
        self.assertIn('coverage_complete', report)

    def test_unknown_lifetime_preserves_home_and_stops(self):
        result = {'elapsed': 0.1, 'returncode': 0, 'error': 'query_unknown',
                  'outcome_class': 'driver_error', 'assertion': 'skipped_event_failed',
                  'process_lifetime': {'recovery_complete': False}, 'retain_home': True,
                  'stop_batch': True}
        with patch.object(self.driver.shutil, 'rmtree') as cleanup:
            code, report, calls, _ = self.main_run(result=result)
        self.assertEqual((code, calls), (1, 1))
        cleanup.assert_not_called()
        row = report['cells']['pretool_safe']['sides']['baseline']['raw_rows'][0]
        self.assertEqual(row['home_cleanup']['status'], 'retained')
        self.assertFalse(report['accepted'])

    def test_publication_failure_is_not_recursive_and_retains_result_sidecar(self):
        actual = self.driver.write_report
        writes = []
        def publish(path, report):
            writes.append(json.loads(json.dumps(report)))
            if len(writes) == 3:
                raise OSError('fixture publication denied')
            return actual(path, report)
        code, _, calls, out = self.main_run(publisher=publish)
        self.assertEqual((code, calls), (1, 1))
        self.assertEqual(len(writes), 3)
        failed = json.loads(out.with_name(out.name + '.failure.json').read_text())
        row = failed['cells']['pretool_safe']['sides']['baseline']['raw_rows'][0]
        self.assertEqual(row['outcome_class'], 'completed')
        self.assertFalse(failed['accepted'])
        self.assertIn('publication_failure', failed)

    def test_windows_preclose_query_is_read_only_and_denial_fails(self):
        import ctypes
        from types import SimpleNamespace
        class Accounting(ctypes.Structure):
            _fields_ = [('ActiveProcesses', ctypes.c_uint32)]
        for active, denied in [(0, False), (1, False), (0, True)]:
            with self.subTest(active=active, denied=denied):
                def query(job, kind, pointer, size, unused):
                    ctypes.cast(pointer, ctypes.POINTER(Accounting)).contents.ActiveProcesses = active
                    return not denied
                api = SimpleNamespace(QueryInformationJobObject=query)
                owner = SimpleNamespace(process=SimpleNamespace(poll=lambda: 0), job=1,
                                        accounting_type=Accounting, api=api)
                result = self.driver.observe_natural_completion(owner)
                self.assertEqual(result['no_running_members'], not denied and active == 0)

    def test_windows_job_worker_wait_is_outside_hook_timing(self):
        import time
        from types import SimpleNamespace
        process = SimpleNamespace(pid=123, args=['fixture'], returncode=0,
                                  poll=lambda: 0, communicate=lambda *a, **kw: (b'{}', b''))
        owner = SimpleNamespace(process=process, job=object(), close=lambda timeout: {
            'owned_process_exited': True, 'owned_tree_no_running_members': True})
        def await_job(_owner, _deadline, record):
            time.sleep(0.12)
            record.update(no_running_members=True, proof_within_deadline=True)
            return True
        payload = json.dumps({'hook_event_name': 'SessionEnd'}).encode()
        started = time.monotonic()
        with patch.object(self.driver.sys, 'platform', 'win32'), \
                patch.object(self.driver, '_session_end_worker_mode', return_value='automatic'), \
                patch.object(self.driver, '_session_end_worker_started', return_value=True), \
                patch.object(self.driver.OwnedProcess, 'spawn', return_value=owner), \
                patch.object(self.driver, 'observe_natural_completion',
                             return_value={'no_running_members': False, 'active_processes': 1}), \
                patch.object(self.driver, 'observe_natural_until_deadline', side_effect=await_job):
            timing = self.driver.run_event('fixture', REPO_ROOT, self.work, payload, 3.0)
        self.assertGreater(time.monotonic() - started, 0.1)
        self.assertLess(timing['elapsed_raw'], 0.1)
        self.assertIsNone(timing['error'])
        self.assertTrue(timing['process_lifetime']['natural_completion']['outside_hook_timing'])
        self.assertTrue(timing['process_lifetime']['recovery_complete'])

    def test_windows_job_unknown_child_is_not_deferred(self):
        from types import SimpleNamespace
        process = SimpleNamespace(pid=123, args=['fixture'], returncode=0,
                                  poll=lambda: 0, communicate=lambda *a, **kw: (b'{}', b''))
        owner = SimpleNamespace(process=process, job=object(), close=lambda timeout: {
            'owned_process_exited': True, 'owned_tree_no_running_members': True})
        def unverified(_owner, _deadline, record):
            record.update(no_running_members=False, error='job_query_denied')
            return False
        payload = json.dumps({'hook_event_name': 'SessionEnd'}).encode()
        with patch.object(self.driver.sys, 'platform', 'win32'), \
                patch.object(self.driver, '_session_end_worker_mode', return_value='automatic'), \
                patch.object(self.driver, '_session_end_worker_started', return_value=False), \
                patch.object(self.driver.OwnedProcess, 'spawn', return_value=owner), \
                patch.object(self.driver, 'observe_natural_completion',
                             return_value={'no_running_members': False, 'active_processes': 1}), \
                patch.object(self.driver, 'observe_natural_until_deadline', side_effect=unverified):
            timing = self.driver.run_event('fixture', REPO_ROOT, self.work, payload, 3.0)
        self.assertEqual(timing['error'], 'ProcessTreeError:natural_completion_unverified')
        self.assertTrue(timing['retain_home'])
        self.assertTrue(timing['stop_batch'])
        self.driver._RETAINED_EVENT_OWNERS.remove(owner)

    def test_windows_deferred_wait_exception_still_closes_job_and_retains_home(self):
        from types import SimpleNamespace
        process = SimpleNamespace(pid=123, args=['fixture'], returncode=0,
                                  poll=lambda: 0, communicate=lambda *a, **kw: (b'{}', b''))
        closed = []
        def close(timeout):
            closed.append(timeout)
            return {'owned_process_exited': True, 'owned_tree_no_running_members': True}
        owner = SimpleNamespace(process=process, job=object(), close=close)
        payload = json.dumps({'hook_event_name': 'SessionEnd'}).encode()
        with patch.object(self.driver.sys, 'platform', 'win32'), \
                patch.object(self.driver, '_session_end_worker_mode', return_value='automatic'), \
                patch.object(self.driver, '_session_end_worker_started', return_value=True), \
                patch.object(self.driver.OwnedProcess, 'spawn', return_value=owner), \
                patch.object(self.driver, 'observe_natural_completion',
                             return_value={'no_running_members': False, 'active_processes': 1}), \
                patch.object(self.driver, 'observe_natural_until_deadline', side_effect=OSError('denied')):
            timing = self.driver.run_event('fixture', REPO_ROOT, self.work, payload, 3.0)
        self.assertEqual(timing['error'], 'ProcessTreeError:worker_job_completion_unverified')
        self.assertTrue(closed)
        self.assertTrue(timing['retain_home'])
        self.assertTrue(timing['stop_batch'])
        self.driver._RETAINED_EVENT_OWNERS.remove(owner)

    def test_recovery_has_one_five_second_deadline_and_never_closes_locked_pipes(self):
        from types import SimpleNamespace
        now, close_budgets, drain_budgets = [0.0], [], []
        pipe = unittest.mock.Mock()
        calls = []
        class Process:
            pid = 123
            args = ['fixture']
            returncode = None
            stdin = stdout = stderr = pipe
            def poll(self):
                return self.returncode
            def communicate(self, input=None, timeout=None):
                calls.append(timeout)
                if len(calls) == 1:
                    raise subprocess.TimeoutExpired(self.args, timeout, output=b'{}')
                drain_budgets.append(timeout)
                now[0] += timeout
                raise subprocess.TimeoutExpired(self.args, timeout)
        process = Process()
        def close(timeout):
            close_budgets.append(timeout)
            now[0] += timeout + 0.25  # adversarial close overruns its own allowance
            process.returncode = 1
            return {'owned_process_exited': True, 'owned_tree_no_running_members': True}
        owner = SimpleNamespace(process=process, close=close)
        with patch.object(self.driver.OwnedProcess, 'spawn', return_value=owner), \
             patch.object(self.driver.time, 'monotonic', side_effect=lambda: now[0]), \
             patch.object(self.driver.time, 'perf_counter', return_value=0.0):
            timing = self.driver.run_event('fixture', REPO_ROOT, self.work, b'{}', 3.0)
        self.assertEqual(close_budgets, [3.0])
        self.assertEqual(drain_budgets, [1.75])
        self.assertEqual(now[0], 5.0)
        self.assertFalse(timing['process_lifetime']['recovery_complete'])
        self.assertTrue(timing['retain_home'])
        self.assertTrue(timing['stop_batch'])
        self.assertTrue(timing['error'].startswith('TimeoutExpired'))
        pipe.close.assert_not_called()
        self.driver._RETAINED_EVENT_OWNERS.remove(owner)

    def test_query_exception_retains_home_even_after_successful_kill(self):
        from types import SimpleNamespace
        process = SimpleNamespace(pid=123, args=['fixture'], returncode=0,
                                  poll=lambda: 0, communicate=lambda *a, **kw: (b'{}', b''))
        owner = SimpleNamespace(process=process, close=lambda timeout: {
            'owned_process_exited': True, 'owned_tree_no_running_members': True})
        with patch.object(self.driver.OwnedProcess, 'spawn', return_value=owner), \
             patch.object(self.driver, 'observe_natural_completion', side_effect=OSError('query denied')):
            timing = self.driver.run_event('fixture', REPO_ROOT, self.work, b'{}', 3.0)
        self.assertIn('query denied', timing['error'])
        self.assertTrue(timing['retain_home'])
        self.assertTrue(timing['stop_batch'])
        self.driver._RETAINED_EVENT_OWNERS.remove(owner)

    def test_cleanup_error_does_not_replace_event_timeout(self):
        bad = {'elapsed': 3.0, 'returncode': None, 'error': 'TimeoutExpired:original',
               'outcome_class': 'timeout', 'assertion': 'skipped_event_failed'}
        def cleanup(home):
            raise PermissionError('cleanup denied')
        code, report, calls, _ = self.main_run(result=bad, cleanup=cleanup)
        row = report['cells']['pretool_safe']['sides']['baseline']['raw_rows'][0]
        self.assertEqual((code, calls), (1, 1))
        self.assertEqual(row['error'], 'TimeoutExpired:original')
        self.assertIn('cleanup denied', row['home_cleanup']['error'])

    def test_detached_worker_finishes_before_fixture_is_removed(self):
        """A real detached writer delayed past three seconds retains its HOME."""
        import time
        data_dir = self.work / "attempt" / "private"
        controls = data_dir / "sessions-v2" / ".locks"
        controls.mkdir(parents=True)
        claim = controls / "retention-trigger.claim"
        claim.write_text(json.dumps({"token": "fixture"}), encoding="utf-8")
        (controls / "retention-trigger.json").write_text(json.dumps({
            "last_attempt_at": "2026-01-01T00:00:00Z"}), encoding="utf-8")
        worker = self.work / "detached-worker.py"
        worker.write_text(
            "import json, sys, time\n"
            "from pathlib import Path\n"
            "controls = Path(sys.argv[1])\n"
            "time.sleep(3.2)\n"
            "assert controls.is_dir(), 'fixture removed while worker was active'\n"
            "(controls / 'retention-trigger.json').write_text(json.dumps({"
            "'last_attempt_at': '2026-01-01T00:00:00Z', "
            "'last_success_at': '2026-01-01T00:00:01Z', "
            "'last_outcome': {'refused': None}}))\n"
            "(controls / 'retention-trigger.claim').unlink()\n",
            encoding="utf-8")
        flags = ({"start_new_session": True} if os.name == "posix" else {
            "creationflags": subprocess.DETACHED_PROCESS | subprocess.CREATE_NEW_PROCESS_GROUP})
        proc = subprocess.Popen([sys.executable, str(worker), str(controls)],
                                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL, **flags)
        started = time.monotonic()
        try:
            terminal = self.driver._wait_session_end_worker(data_dir, started + 8)
            self.assertIsNotNone(terminal)
            self.assertGreater(time.monotonic() - started, 3.0)
            self.assertTrue(controls.is_dir())
            self.assertEqual(proc.wait(timeout=5), 0)
            self.assertTrue(terminal["claim_released"])
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=5)

    def test_skip_without_success_never_proves_worker_completion(self):
        import time
        data_dir = self.work / "attempt" / "private"
        controls = data_dir / "sessions-v2" / ".locks"
        controls.mkdir(parents=True)
        (controls / "retention-trigger.json").write_text(json.dumps({
            "last_attempt_at": "2026-01-01T00:00:00Z",
            "last_skip": {"reason": "claim_held"}}), encoding="utf-8")
        with patch.object(self.driver, "PERF_WORKER_POLL_SECONDS", 0.02):
            terminal = self.driver._wait_session_end_worker(data_dir, time.monotonic() + 0.15)
        self.assertIsNone(terminal)
        self.assertTrue(data_dir.exists())

    def test_session_end_without_worker_proof_retains_home_and_stops(self):
        with patch.object(self.driver, "_session_end_worker_mode", return_value="automatic"), \
                patch.object(self.driver, "seed_active_session"), \
                patch.object(self.driver, "PERF_WORKER_SETTLE_SECONDS", 0.05):
            code, report, calls, _ = self.main_run(cells="session_end", name="unproven-worker")
        row = report["cells"]["session_end"]["sides"]["baseline"]["raw_rows"][0]
        retained = Path(row["home_cleanup"]["path"])
        try:
            self.assertEqual((code, calls), (1, 1))
            self.assertEqual(row["home_cleanup"]["status"], "worker_pending")
            self.assertTrue(row["stop_batch"])
            self.assertTrue(retained.is_dir())
        finally:
            # The mocked event never spawned a process.
            self.driver.shutil.rmtree(retained)

    def test_session_end_worker_shape_detection_fails_closed(self):
        tree = self.work / "tree"
        source = tree / "scripts" / "context_guard.py"
        source.parent.mkdir(parents=True)
        source.write_text("def handle_session_end():\n utc_now()\n save_state()\n write_recovery()\n")
        self.assertEqual(self.driver._session_end_worker_mode(tree), "disabled")
        source.write_text("def handle_session_end():\n _retention_session_end_trigger()\n")
        self.assertEqual(self.driver._session_end_worker_mode(tree), "automatic")
        source.write_text("def handle_session_end():\n unknown_worker()\n")
        self.assertEqual(self.driver._session_end_worker_mode(tree), "unknown")

    def test_real_timeout_with_inherited_output_is_reaped_before_home_cleanup(self):
        self.real_descendant(hold_stdout=True, parent_wait=True)

    def test_real_descendant_wrapper_quotes_platform_paths(self):
        self.assertEqual(fixture_python_command("C:\\a b\\py.exe", "C:\\o'ne\\parent.py", windows=True),
                         "& 'C:\\a b\\py.exe' 'C:\\o''ne\\parent.py'")
        self.assertEqual(fixture_python_command('/a b/python', "/o'ne/parent.py", windows=False),
                         "exec '/a b/python' '/o'\"'\"'ne/parent.py'")

    def test_real_descendant_setup_failure_still_reaps_owned_shell(self):
        with patch(__name__ + '.fixture_python_command', return_value='exit 3'):
            with self.assertRaisesRegex(AssertionError, 'fixture child never reached'):
                self.real_descendant(hold_stdout=True, parent_wait=True)
        self.assertFalse(self.retain_unproven_fixture)

    def test_real_descendant_unknown_owner_preserves_fixture(self):
        with patch.object(self.driver, 'run_event', side_effect=RuntimeError('fixture failure')):
            with self.assertRaisesRegex(RuntimeError, 'fixture failure'):
                self.real_descendant(hold_stdout=True, parent_wait=True)
        self.assertTrue(self.retain_unproven_fixture)
        # This negative control mocked run_event without creating a process.
        self.retain_unproven_fixture = False

    @unittest.skipUnless(os.name == 'posix', 'real POSIX group fixture, not Windows proof')
    def test_real_exited_leader_with_live_descendant_cannot_pass_after_kill(self):
        self.real_descendant(hold_stdout=False, parent_wait=False)

    def real_descendant(self, *, hold_stdout, parent_wait):
        child = self.work / 'child.py'
        parent = self.work / 'parent.py'
        marker = self.work / 'child-pid'
        child.write_text('import os,time\nfrom pathlib import Path\n'
                         f'Path({str(marker)!r}).write_text(str(os.getpid()))\n'
                         'time.sleep(60)\n', encoding='utf-8')
        stdout_arg = '' if hold_stdout else ', stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL'
        parent.write_text('import subprocess,sys,time\nfrom pathlib import Path\n'
                          f'p=subprocess.Popen([sys.executable,{str(child)!r}]{stdout_arg})\n'
                          f'while not Path({str(marker)!r}).exists():\n time.sleep(0.01)\n'
                          "print('{}',flush=True)\n" + ('time.sleep(60)\n' if parent_wait else ''),
                          encoding='utf-8')
        wrapper = fixture_python_command(sys.executable, str(parent), windows=sys.platform == 'win32')
        # This fixture deadline includes shell and interpreter startup; it is
        # not the production performance budget tested by the clock controls.
        timeout = 8.0
        owners = []
        spawn = self.driver.OwnedProcess.spawn
        def capture_owner(*args, **kwargs):
            owner = spawn(*args, **kwargs)
            owners.append(owner)
            return owner
        try:
            with patch.object(self.driver.OwnedProcess, 'spawn', side_effect=capture_owner):
                timing = self.driver.run_event(wrapper, REPO_ROOT, self.work, b'{}', timeout)
            self.assertTrue(marker.exists(), f'fixture child never reached: {timing}')
            self.assertNotEqual(self.driver.classify_outcome(timing['elapsed_raw'], timing['returncode'],
                                                            timing['error'], timeout), 'completed')
            self.assertTrue(timing['process_lifetime']['cleanup']['owned_tree_no_running_members'])
            if parent_wait:
                self.assertTrue(timing['error'].startswith('TimeoutExpired'))
                self.assertTrue(timing['process_lifetime']['drain_complete'])
            else:
                self.assertIn('natural_completion_unverified', timing['error'])
                self.assertTrue(timing['retain_home'])
                self.assertIn(owners[0], self.driver._RETAINED_EVENT_OWNERS)
        finally:
            # An assertion or interruption must not delete a fixture while its
            # actual owned process tree may still use it. close() caches proof.
            try:
                cleanup = owners[0].close(5) if owners else {}
            except BaseException:
                cleanup = {}
            stopped = (cleanup.get('owned_process_exited') is True
                       and cleanup.get('owned_tree_no_running_members') is True
                       and not cleanup.get('process_group_cleanup_error'))
            if stopped:
                for owner in owners:
                    if owner in self.driver._RETAINED_EVENT_OWNERS:
                        self.driver._RETAINED_EVENT_OWNERS.remove(owner)
            else:
                self.retain_unproven_fixture = True

    def test_main_interrupt_and_poll_failures_respect_owned_lifetime(self):
        from types import SimpleNamespace
        original = self.driver.run_standard_attempt
        actual_remove = self.driver.shutil.rmtree
        for stage in ('communicate', 'close', 'drain', 'pre_poll', 'post_poll'):
            with self.subTest(stage=stage):
                polls, communications, close_calls = [], [], []
                class Process:
                    pid = 123
                    args = ['fixture']
                    returncode = None
                    def poll(process):
                        polls.append(1)
                        if (stage == 'pre_poll' and len(polls) == 1
                                or stage == 'post_poll' and len(polls) == 2):
                            raise OSError('poll unavailable')
                        return process.returncode
                    def communicate(process, input=None, timeout=None):
                        communications.append(timeout)
                        if len(communications) == 1:
                            if stage == 'communicate':
                                raise KeyboardInterrupt('event interrupted')
                            raise subprocess.TimeoutExpired(process.args, timeout, output=b'{}')
                        if stage == 'drain':
                            raise KeyboardInterrupt('drain interrupted')
                        return b'{}', b''
                process = Process()
                def close(timeout):
                    close_calls.append(timeout)
                    if stage == 'close':
                        raise KeyboardInterrupt('close interrupted')
                    process.returncode = -9
                    return {'owned_process_exited': True, 'owned_tree_no_running_members': True}
                owner = SimpleNamespace(process=process, close=close)
                before_retained = len(self.driver._RETAINED_EVENT_OWNERS)
                with patch.object(self.driver.OwnedProcess, 'spawn', return_value=owner), \
                     patch.object(self.driver.shutil, 'rmtree', wraps=actual_remove) as remove:
                    code, report, calls, _ = self.main_run(
                        runner=original, name='interrupt-' + stage)
                row = report['cells']['pretool_safe']['sides']['baseline']['raw_rows'][0]
                self.assertEqual((code, calls), (1, 1))
                self.assertEqual(len(close_calls), 1, 'poll failure skipped best-effort close')
                safe = stage == 'communicate'
                if not safe:
                    remove.assert_not_called()
                self.assertIn('process_lifetime', row)
                self.assertEqual(row['process_lifetime']['recovery_complete'], safe)
                if safe:
                    remove.assert_called_once()
                    self.assertEqual(row['home_cleanup']['status'], 'removed')
                    self.assertFalse(Path(remove.call_args.args[0]).exists())
                else:
                    remove.assert_not_called()
                    self.assertEqual(row['home_cleanup']['status'], 'retained')
                    self.assertTrue(row['stop_batch'])
                self.assertFalse(report['accepted'])
                if stage in ('communicate', 'close', 'drain'):
                    self.assertIn('KeyboardInterrupt', report['driver_failure'])
                if stage.endswith('poll'):
                    key = 'leader_rc_before_cleanup_error' if stage == 'pre_poll' else 'leader_rc_after_cleanup_error'
                    self.assertIn('OSError', row['process_lifetime'][key])
                del self.driver._RETAINED_EVENT_OWNERS[before_retained:]

    def test_interrupted_lifecycle_and_seed_extra_carry_lifetime_to_main(self):
        from types import SimpleNamespace
        for cell in ('lifecycle_matched', 'subagent_events'):
            with self.subTest(cell=cell):
                class Process:
                    pid = 123
                    args = ['fixture']
                    returncode = None
                    def poll(self):
                        return None
                    def communicate(self, input=None, timeout=None):
                        raise KeyboardInterrupt('event interrupted')
                owner = SimpleNamespace(process=Process(), close=lambda timeout: {
                    'owned_process_exited': False, 'owned_tree_no_running_members': False,
                    'process_group_cleanup_error': 'fixture denial'})
                before_retained = len(self.driver._RETAINED_EVENT_OWNERS)
                with patch.object(self.driver.OwnedProcess, 'spawn', return_value=owner), \
                     patch.object(self.driver, 'seed_active_session'), \
                     patch.object(self.driver.shutil, 'rmtree') as remove:
                    code, report, _, _ = self.main_run(cells=cell, name='interrupt-' + cell)
                row = report['cells'][cell]['sides']['baseline']['raw_rows'][0]
                self.assertEqual(code, 1)
                remove.assert_not_called()
                self.assertTrue(row['retain_home'])
                self.assertFalse(row['process_lifetime']['recovery_complete'])
                self.assertEqual(row['home_cleanup']['status'], 'retained')
                self.assertIn('KeyboardInterrupt', report['driver_failure'])
                del self.driver._RETAINED_EVENT_OWNERS[before_retained:]

    def test_unwitnessed_standard_stop_memory_exceptions_retain_home(self):
        original = self.driver.run_standard_attempt
        for cell, method in [('pretool_safe', 'run_standard_attempt'),
                             ('stop_s1', 'run_stop_cell'), ('memory_stop', 'run_memory_attempt')]:
            with self.subTest(cell=cell):
                def unknown(*args, **kwargs):
                    raise OSError('unwitnessed fixture failure')
                with patch.object(self.driver, method, side_effect=unknown), \
                     patch.object(self.driver.shutil, 'rmtree') as remove:
                    # main_run's standard runner patch is intentionally the same
                    # unknown function for the standard route.
                    code, report, _, _ = self.main_run(cells=cell, name='unknown-' + cell,
                                                       runner=unknown if cell == 'pretool_safe' else original)
                row = report['cells'][cell]['sides']['baseline']['raw_rows'][0]
                self.assertEqual(code, 1)
                remove.assert_not_called()
                self.assertEqual(row['home_cleanup']['status'], 'retained')
                self.assertTrue(row['stop_batch'])
                self.assertFalse(report['accepted'])


class NaturalQuiescenceTests(unittest.TestCase):
    """Read-only Job quiescence consumes the ORIGINAL command deadline."""

    def setUp(self):
        sys.path.insert(0, str(REPO_ROOT / 'tools/validation'))
        import perf_ab
        self.driver = perf_ab
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.work = Path(self.tmp.name)
        self.retained_before = len(perf_ab._RETAINED_EVENT_OWNERS)
        self.addCleanup(lambda: perf_ab._RETAINED_EVENT_OWNERS.__delitem__(
            slice(self.retained_before, None)))

    def fixture(self, mode):
        from types import SimpleNamespace
        now, observations, sleeps, closes = [0.0], [], [], []
        def clock():
            return now[0]
        def sleep(seconds):
            sleeps.append(seconds)
            if mode == 'interrupt':
                raise KeyboardInterrupt('quiescence wait interrupted')
            now[0] += seconds
            self.assertLessEqual(len(sleeps), 200, 'fake clock did not advance')
        def communicate(input=None, timeout=None):
            now[0] = 2.99999 if mode == 'late_zero' else 1.52
            return b'{}', b''
        process = SimpleNamespace(pid=123, args=['synthetic'], returncode=0,
                                  poll=lambda: 0, communicate=communicate)
        def observe(owner):
            if mode == 'late_zero':
                now[0] = 3.00001  # Query entered before3, returned empty just after3.
                item = {'no_running_members': True, 'active_processes': 0}
            elif mode == 'query_denied' and observations:
                item = {'no_running_members': False, 'error': 'job_query_denied'}
            elif mode == 'unknown_posix':
                item = {'no_running_members': False, 'error': 'process_group_state_unknown'}
            else:
                empty = mode == 'within' and now[0] >= 1.62
                item = {'no_running_members': empty, 'active_processes': 0 if empty else 1}
            observations.append(dict(item))
            return item
        def close(timeout):
            closes.append({'time': now[0], 'last': dict(observations[-1])})
            now[0] += 0.02  # Recovery must not enter the business elapsed field.
            return {'owned_process_exited': True, 'owned_tree_no_running_members': True,
                    'process_group_cleanup_error': None}
        owner = SimpleNamespace(process=process, close=close)
        with patch.object(self.driver.OwnedProcess, 'spawn', return_value=owner), \
             patch.object(self.driver, 'observe_natural_completion', side_effect=observe), \
             patch.object(self.driver.time, 'perf_counter', side_effect=clock), \
             patch.object(self.driver.time, 'monotonic', side_effect=clock), \
             patch.object(self.driver.time, 'sleep', side_effect=sleep):
            try:
                timing = self.driver.run_event('synthetic', REPO_ROOT, self.work, b'{}', 3.0)
            except KeyboardInterrupt as exc:
                return exc, observations, sleeps, closes
        return timing, observations, sleeps, closes

    def test_known_active_becomes_empty_within_original_deadline(self):
        timing, observations, sleeps, closes = self.fixture('within')
        self.assertIsNone(timing['error'])
        self.assertAlmostEqual(timing['elapsed_raw'], 1.62)
        self.assertTrue(sleeps)
        self.assertEqual(closes[0]['last']['active_processes'], 0, 'close preceded natural empty')
        natural = timing['process_lifetime']['natural_completion']
        self.assertEqual(natural['first_observation']['active_processes'], 1)
        self.assertEqual(natural['last_observation']['active_processes'], 0)
        self.assertEqual(natural['observations'], len(observations))
        self.assertGreaterEqual(natural['wait_elapsed'], 0.1 - 1e-10)
        self.assertTrue(natural['proof_within_deadline'])
        self.assertTrue(timing['process_lifetime']['recovery_complete'])
        self.assertFalse(timing['retain_home'])

    def test_active_at_deadline_cannot_use_recovery_empty_as_success(self):
        timing, _, sleeps, closes = self.fixture('active')
        self.assertTrue(timing['error'].startswith('TimeoutExpired'))
        self.assertAlmostEqual(timing['elapsed_raw'], 3.0)
        self.assertAlmostEqual(closes[0]['time'], 3.0)
        self.assertTrue(sleeps)
        self.assertTrue(timing['retain_home'])
        self.assertTrue(timing['stop_batch'])
        self.assertFalse(timing['process_lifetime']['recovery_complete'])

    def test_empty_query_returning_after_deadline_is_unrounded_failure(self):
        timing, observations, _, _ = self.fixture('late_zero')
        self.assertEqual(timing['elapsed'], 3.0)
        self.assertEqual(timing['elapsed_raw'], 3.00001)
        self.assertTrue(timing['error'].startswith('TimeoutExpired'))
        self.assertEqual(len(observations), 1)
        self.assertFalse(timing['process_lifetime']['natural_completion']['proof_within_deadline'])

    def test_query_denial_is_never_retried_to_success(self):
        timing, observations, sleeps, _ = self.fixture('query_denied')
        self.assertEqual(len(observations), 2)
        self.assertEqual(len(sleeps), 1)
        self.assertEqual(timing['process_lifetime']['natural_completion']['error'], 'job_query_denied')
        self.assertTrue(timing['retain_home'])
        self.assertTrue(timing['stop_batch'])

    def test_unknown_posix_state_is_not_a_known_active_count(self):
        timing, observations, sleeps, _ = self.fixture('unknown_posix')
        self.assertEqual(len(observations), 1)
        self.assertEqual(sleeps, [])
        self.assertTrue(timing['retain_home'])
        self.assertTrue(timing['stop_batch'])

    def test_wait_interrupt_keeps_lifetime_and_home_protection(self):
        interrupt, observations, sleeps, closes = self.fixture('interrupt')
        self.assertIsInstance(interrupt, KeyboardInterrupt)
        timing = interrupt.perf_event_timing
        self.assertEqual(len(observations), 1)
        self.assertEqual(len(sleeps), 1)
        self.assertEqual(len(closes), 1)
        self.assertTrue(timing['retain_home'])
        self.assertTrue(timing['stop_batch'])
        self.assertFalse(timing['process_lifetime']['recovery_complete'])

    def test_shared_wait_uses_caller_clock_and_readonly_observer(self):
        now, record = [1000.0], {"no_running_members": False}
        def clock():
            return now[0]
        def observe(owner):
            empty = now[0] >= 1000.02
            return {'no_running_members': empty, 'active_processes': 0 if empty else 1}
        def sleep(seconds):
            now[0] += seconds
        with patch.object(self.driver.time, 'perf_counter', side_effect=AssertionError('wrong clock domain')), \
             patch.object(self.driver, 'observe_natural_completion', side_effect=AssertionError('wrong observer')), \
             patch.object(self.driver.time, 'sleep', side_effect=sleep):
            ready = self.driver.observe_natural_until_deadline(
                object(), 1000.03, record, observe=observe, clock=clock)
        self.assertTrue(ready)
        self.assertTrue(record['proof_within_deadline'])
        self.assertAlmostEqual(record['wait_elapsed'], 0.02)

    def test_shared_wait_rejects_expired_stale_success_record(self):
        record = {'no_running_members': True, 'proof_within_deadline': True}
        observe = unittest.mock.Mock(side_effect=AssertionError('expired query'))
        ready = self.driver.observe_natural_until_deadline(
            object(), 3.0, record, observe=observe, clock=lambda: 3.00001)
        self.assertFalse(ready)
        observe.assert_not_called()
        self.assertFalse(record['no_running_members'])
        self.assertFalse(record['proof_within_deadline'])
        self.assertTrue(record['deadline_exhausted'])
        self.assertEqual(record['observations'], 0)


class ExplicitWindowsShellTests(unittest.TestCase):
    def setUp(self):
        from tools.validation import perf_ab
        self.driver = perf_ab
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.shell = self.root / 'pwsh.exe'
        self.shell.write_bytes(b'fake shell executable')

    def test_version_identity_and_exact_production_parse_arguments(self):
        from types import SimpleNamespace
        def run(argv, **kwargs):
            self.assertEqual(argv[:3], [str(self.shell.resolve()), '-NoProfile', '-Command'])
            if 'CG_PERF_WRAPPER_INPUT' in kwargs.get('env', {}):
                self.assertIn('Parser]::ParseInput', argv[3])
                seen.append(kwargs['env']['CG_PERF_WRAPPER_INPUT'])
                return SimpleNamespace(returncode=0, stdout=b'CG-PARSE-OK')
            self.assertEqual(argv[3], '$PSVersionTable.PSVersion.ToString()')
            return SimpleNamespace(returncode=0, stdout=b'7.5.0\n')
        seen = []
        wrappers = {'baseline': '$value = "a b"', 'candidate': '$value = "中文"'}
        with patch.object(sys, 'platform', 'win32'), patch.object(self.driver.subprocess, 'run', side_effect=run):
            identity = self.driver.inspect_windows_shell(self.shell)
            hashes = self.driver.preflight_windows_wrappers(identity, wrappers)
        self.assertEqual(identity['version'], '7.5.0')
        self.assertEqual(identity['sha256'], self.driver.sha256_bytes(self.shell.read_bytes()))
        self.assertEqual(seen, list(wrappers.values()))
        self.assertEqual(hashes, {name: self.driver.sha256_bytes(text.encode())
                                  for name, text in wrappers.items()})

    def test_missing_changed_and_bad_version_are_rejected(self):
        from types import SimpleNamespace
        with patch.object(sys, 'platform', 'win32'):
            with self.assertRaisesRegex(ValueError, 'absolute regular'):
                self.driver.inspect_windows_shell(self.root / 'missing.exe')
            for returncode, stdout in ((0, b'bad-version'), (1, b'7.5.0')):
                with self.subTest(returncode=returncode, stdout=stdout), \
                        patch.object(self.driver.subprocess, 'run',
                                     return_value=SimpleNamespace(returncode=returncode, stdout=stdout)), \
                        self.assertRaisesRegex(ValueError, 'version or file identity'):
                    self.driver.inspect_windows_shell(self.shell)
            def changed(*_args, **_kwargs):
                self.shell.write_bytes(b'changed executable')
                return SimpleNamespace(returncode=0, stdout=b'7.5.0')
            with patch.object(self.driver.subprocess, 'run', side_effect=changed), \
                    self.assertRaisesRegex(ValueError, 'version or file identity'):
                self.driver.inspect_windows_shell(self.shell)

    def test_bad_production_parse_output_is_rejected(self):
        from types import SimpleNamespace
        identity = {'path': str(self.shell), 'version': '7.5.0', 'sha256': 'a' * 64}
        with patch.object(self.driver.subprocess, 'run',
                          return_value=SimpleNamespace(returncode=0, stdout=b'wrong')), \
                self.assertRaisesRegex(ValueError, 'wrapper parse probe failed'):
            self.driver.preflight_windows_wrappers(identity, {'candidate': 'production command'})

    def test_non_windows_rejects_explicit_shell(self):
        with patch.object(sys, 'platform', 'darwin'), \
                self.assertRaisesRegex(ValueError, 'only on Windows'):
            self.driver.inspect_windows_shell(self.shell)

    def test_explicit_shell_cannot_select_other_cells_or_wrapper_override(self):
        for extra in (['--cells', 'pretool_safe'],
                      ['--cells', 'session_end', '--wrapper-override', 'echo test']):
            argv = ['perf_ab', '--baseline', str(REPO_ROOT), '--candidate', str(REPO_ROOT),
                    '--attempts', '1', '--windows-shell', str(self.shell),
                    '--out', str(self.root / 'bad.json'), *extra]
            with self.subTest(extra=extra), patch.object(sys, 'argv', argv), \
                    patch.object(self.driver, 'load_hasher', return_value=True), \
                    patch.object(self.driver, 'tree_digest', return_value='a' * 64), \
                    patch.object(self.driver, 'source_identities', return_value={}), \
                    self.assertRaises(SystemExit) as stopped:
                self.driver.main()
            self.assertEqual(stopped.exception.code, 2)
            self.assertFalse((self.root / 'bad.json').exists())

    def test_real_event_call_passes_exact_wrapper_without_requoting(self):
        from types import SimpleNamespace
        process = SimpleNamespace(pid=123, args=['fixture'], returncode=0,
                                  poll=lambda: 0, communicate=lambda *a, **kw: (b'{}', b''))
        owner = SimpleNamespace(process=process, close=lambda timeout: {
            'owned_process_exited': True, 'owned_tree_no_running_members': True})
        wrapper = '$f = "C:\\Program Files\\中文"; & $f hook SessionEnd'
        with patch.object(sys, 'platform', 'win32'), \
                patch.object(self.driver, '_session_end_worker_mode', return_value='disabled'), \
                patch.object(self.driver.OwnedProcess, 'spawn', return_value=owner) as spawn, \
                patch.object(self.driver, 'observe_natural_completion',
                             return_value={'no_running_members': True}):
            timing = self.driver.run_event(wrapper, REPO_ROOT, self.root,
                                           b'{"hook_event_name":"SessionEnd"}', 3.0,
                                           windows_shell=str(self.shell))
        self.assertIsNone(timing['error'])
        self.assertEqual(spawn.call_args.args[0],
                         [str(self.shell), '-NoProfile', '-Command', wrapper])

    def test_windows_scoped_session_end_cannot_omit_explicit_shell(self):
        digest = 'a' * 64
        manifest = self.root / 'scope.json'
        manifest.write_text(json.dumps({
            'schema': 'perf-scoped/v1', 'cells': ['session_end'], 'attempts': 20,
            'baseline_runtime_digest': digest, 'candidate_runtime_digest': digest,
            'budgets': {'elapsed': {'relative': 0.1, 'absolute': 0.05}},
        }), encoding='utf-8')
        output = self.root / 'missing-shell.json'
        argv = ['perf_ab', '--baseline', str(self.root), '--candidate', str(self.root),
                '--attempts', '20', '--formal', '--scope-manifest', str(manifest),
                '--out', str(output)]
        with patch.object(sys, 'argv', argv), patch.object(sys, 'platform', 'win32'), \
                patch.object(sys, 'stderr', new_callable=io.StringIO) as errors, \
                patch.object(self.driver, 'load_hasher', return_value=True), \
                patch.object(self.driver, 'tree_digest', return_value=digest), \
                patch.object(self.driver, 'source_identities', return_value={}), \
                patch.object(self.driver.OwnedProcess, 'spawn') as spawn, \
                self.assertRaises(SystemExit) as stopped:
            self.driver.main()
        self.assertEqual(stopped.exception.code, 2)
        self.assertIn("requires --windows-shell", errors.getvalue())
        spawn.assert_not_called()
        self.assertFalse(output.exists())


if __name__ == "__main__":
    unittest.main()
