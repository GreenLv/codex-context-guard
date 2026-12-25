"""No-model end-to-end rehearsal of the supervised upgrade in a synthetic HOME."""
from __future__ import annotations

import contextlib
import io
import json
import os
import shutil
import unittest
import zipfile
from pathlib import Path
from unittest import mock

from tests import test_daily_upgrade as fixture
from tools.validation import daily_exit_host as host
from tools.validation import daily_one_exit as once

U = fixture.U


class OneExit(fixture.DailyUpgradeCase):
    def setUp(self):
        super().setUp()
        self.patch(host, "daily", U)
        self.patch(once, "daily", U)
        self.old = fixture.make_artifact(Path(self.fake.market_root), fixture.OLD)
        shutil.copytree(self.old, self.cache_root / fixture.OLD)
        self.desktop = self.tmp / "Desktop.exe"
        self.desktop.write_bytes(b"fixture")
        self.data = self.daily / "plugins" / "data" / once.backup.DATA_NAME
        self.data.mkdir(parents=True)
        self.state = self.data / "state"
        self.state.write_bytes(b"private test data")
        self.plan_path = self.write_plan(desktop_executable=str(self.desktop), data_dir=str(self.data))
        self.real_commands = U.preflight_commands
        self.commands = mock.Mock(return_value={})
        self.patch(U, "preflight_commands", self.commands)
        self.patch(U, "_runtime_activity", mock.Mock(return_value={"status": "clear"}))
        self.activate = host.activation
        self.patch(host, "activation", mock.Mock(return_value=("exe", str(self.desktop))))
        self.opened = mock.Mock(return_value="requested")
        self.patch(host, "reopen", self.opened)
        self.host_status = fixture.inventory_result("running", desktop_pids=(340,))
        self.patch(host, "clients", lambda plan, tools: self.host_status["status"])
        self.clock = 1
        self.tick = self.quit
        self.patch(U, "_now", lambda: self.clock)
        self.patch(U, "_sleep", self.advance)

    def advance(self, seconds):
        self.assertGreater(seconds, 0)
        self.clock += seconds
        self.tick()
        self.assertLess(self.clock, 4000)

    def quit(self):
        self.host_status = fixture.inventory_result("absent")

    def pending(self):
        self.probe["hooks"] = [{**row, "trustStatus": "modified"} for row in self.trusted_hooks()]

    def supervise(self, *args, expected=0):
        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            rc = self.main("--one-exit", *args)
        self.console = buffer.getvalue()
        self.assertEqual(rc, expected, self.last_stderr() + self.console)
        self.assertNotIn("private test data", self.console + self.last_stderr())

    def assert_no_switch(self):
        self.assertFalse((self.output / U.APPLY_NAME).exists())
        self.assertFalse(any("remove" in call or "add" in call for call in self.fake.calls))
        self.opened.assert_not_called()

    def test_single_exit_and_trust_review_no_second_apply(self):
        self.pending()

        def tick():
            if self.opened.called:
                self.probe["hooks"] = self.trusted_hooks()
                (self.daily / "config.toml").write_text("# official review fixture")
            else:
                self.quit()

        self.tick = tick
        self.supervise()
        self.assertEqual(self.console.count("Quit Desktop"), 1)
        self.assertIn("Settings > Hooks", self.console)
        self.assertEqual(self.read("verify.json")["status"], "hook_trust_pending")
        self.assertEqual(self.read("verify-2.json")["status"], "passed")
        self.assertLess(self.clock, 10)
        self.assertEqual(self.read("one-exit-result.json")["desktop"], "requested")
        self.assertEqual(self.read("guard-data-1.json")["files"], 1)
        self.assertEqual(self.fake.plugin_add_executed, 1)
        self.assertEqual(self.state.read_bytes(), b"private test data")
        self.opened.assert_called_once()

    def test_real_preflight_and_run_from_unrelated_unicode_directory(self):
        self.patch(U, "preflight_commands", self.real_commands)
        original = Path.cwd()
        other = self.tmp / "file system 计划's"
        other.mkdir()
        try:
            os.chdir(other)
            self.supervise()
            self.assertEqual(Path.cwd(), other)
            self.assertEqual(self.read("prepare.json")["subject"]["invocation_cwd"], str(U.ROOT))
            self.supervise()
        finally:
            os.chdir(original)
        self.assertEqual(self.fake.plugin_add_executed, 1)
        self.opened.assert_called_once()
        self.assertNotIn("Quit Desktop", self.console)

    def test_wrong_existing_invocation_cwd_refuses_before_quit(self):
        original = Path.cwd()
        try:
            os.chdir(self.tmp)
            self.assertEqual(self.main("--prepare"), 0)
        finally:
            os.chdir(original)
        self.supervise(expected=2)
        self.assertIn("invocation_cwd", self.last_stderr())
        self.assertNotIn("Quit Desktop", self.console)
        self.assert_no_switch()

    def test_cannot_bypass_backup_using_ordinary_resume(self):
        self.commands.side_effect = U.UpgradeError("launcher Python mismatch")
        self.supervise(expected=2)
        self.assertNotIn("Quit Desktop", self.console)
        self.quit()
        self.assertEqual(self.main("--resume"), 2)
        self.assertIn("--one-exit", self.last_stderr())
        self.assert_no_switch()

    def test_in_place_same_publisher_update_is_rebound_before_apply(self):
        def update():
            self.desktop.write_bytes(b"same signer, updated")
            self.quit()

        self.tick = update
        self.supervise()
        self.assertEqual(self.read("rebind.json")["drift"], ["desktop_executable"])
        sha = U.base.sha(self.output / "prepare-2.json")
        self.assertEqual(self.read("apply.json")["prepared_sha256"], sha)
        self.assertEqual(self.read("guard-data-1.json")["prepared_sha256"], sha)
        self.assertEqual(self.main("--verify"), 0)
        self.assertEqual(self.main("--verify", "--prepared-result", str(self.output / "prepare.json")), 2)

    def test_replaced_publisher_is_not_rebound(self):
        def update():
            self.desktop.write_bytes(b"changed")
            self.publisher["identity"] = "another"
            self.quit()

        self.tick = update
        self.supervise(expected=2)
        self.assert_no_switch()
        self.assertFalse((self.output / "rebind.json").exists())

    def test_prepared_path_cannot_be_replaced_while_waiting(self):
        def change():
            self.write_plan(desktop_executable=str(self.tmp / "Codex"))
            self.quit()

        self.tick = change
        self.supervise(expected=2)
        self.assertIn("plan changed", self.last_stderr())
        self.assert_no_switch()

    def test_partial_official_apply_recovers_using_bound_backup(self):
        self.fake.crash_after_add = True
        self.supervise(expected=2)
        self.assertIn("original journal", self.console)
        self.fake.crash_after_add = False
        self.supervise()
        for verb in ("remove", "add"):
            self.assertEqual(sum(call[1:4] == ["plugin", "marketplace", verb]
                                 for call in self.fake.calls), 1)
        self.assertEqual(self.fake.plugin_add_executed, 1)
        self.assertEqual(len(list(self.output.glob("*.zip"))), 1)

    def test_recovery_refuses_corrupted_backup(self):
        self.fake.crash_after_add = True
        self.supervise(expected=2)
        (self.output / "guard-data-1.zip").write_bytes(b"changed")
        self.fake.crash_after_add = False
        self.supervise(expected=2)
        self.assertIn("backup changed", self.last_stderr())
        self.assertEqual(self.fake.plugin_add_executed, 0)
        self.opened.assert_not_called()

    def test_wait_times_out_with_independent_cli_no_apply(self):
        self.patch(host, "clients", lambda plan, tools: "running")
        self.supervise("--wait-minutes", "1", expected=1)
        self.assertEqual(self.clock, 61)
        self.assert_no_switch()

    def test_no_reopen_option(self):
        self.supervise("--no-reopen")
        self.opened.assert_not_called()
        self.assertEqual(self.read("one-exit-result.json")["verification"], "passed")

    def test_obsolete_store_path_never_prompts_even_with_reopen_disabled(self):
        with mock.patch.object(host, "registered_app", side_effect=U.UpgradeError("package moved")):
            self.supervise("--no-reopen", expected=2)
            self.assertNotIn("Quit Desktop", self.console)
            self.quit()
            self.supervise(expected=2)
        self.assert_no_switch()

    def test_store_registration_changed_during_shutdown_stops_before_removal(self):
        with mock.patch.object(host, "registered_app", side_effect=[
                host.store.parse(b"Pkg|Family!Original|default"), host.store.parse(b"Pkg|Family!Changed|default")]):
            self.supervise("--no-reopen", expected=2)
        self.assertIn("registration changed", self.last_stderr())
        self.assert_no_switch()

    def test_store_drift_after_marketplace_removal_blocks_remaining_writes(self):
        original = host.store.parse(b"Pkg|Family!Original|default")
        changed = host.store.parse(b"Pkg|Family!Changed|default")
        with mock.patch.object(host, "registered_app", side_effect=lambda path:
                               original if self.fake.registered else changed):
            self.supervise("--no-reopen", expected=2)
            self.assertIn("registration changed", self.last_stderr())
            self.supervise("--no-reopen", expected=2)
            self.assertIn("registration changed", self.last_stderr())
            self.assertNotIn("Family!", (self.output / once.MARKER).read_text())
        self.assertFalse(self.fake.registered)
        self.assertEqual(self.fake.plugin_add_executed, 0)
        self.opened.assert_not_called()

    def test_store_two_entries_auto(self):
        registration = host.store.parse(b"Pkg|Family!One|default\nPkg|Family!Two|none\n")
        rows = {31: (1, 5, ("Pkg", "Family!One"))}
        with mock.patch.object(host, "registered_app", return_value=registration), \
                mock.patch.object(host, "sys", platform="win32"), \
                mock.patch.object(host.store, "_snapshot", side_effect=[rows, rows]) as observe:
            host.activation.side_effect = self.activate
            self.supervise()
        self.assertEqual(observe.call_count, 2)
        expected = ("appx", host.store.Target(registration, "Family!One"))
        self.opened.assert_called_once_with(mock.ANY, expected)
        self.assertEqual(self.fake.plugin_add_executed, 1)

    def test_unknown_store_target_stops_before_quit_then_allows_manual_retry(self):
        registration = host.store.parse(b"Pkg|Family!One|default\nPkg|Family!Two|default\n")
        with mock.patch.object(host, "registered_app", return_value=registration), \
                mock.patch.object(host, "sys", platform="win32"), \
                mock.patch.object(host.store, "_snapshot", return_value={}):
            host.activation.side_effect = self.activate
            self.supervise(expected=2)
            self.assertIn("--no-reopen", self.last_stderr())
            self.assertNotIn("Quit Desktop", self.console)
            self.assert_no_switch()
            self.supervise("--no-reopen")
        self.assertEqual(self.fake.plugin_add_executed, 1)
        self.opened.assert_not_called()

    def test_no_reopen_accepts_dual_store_registration_without_a_process(self):
        registration = host.store.parse(b"Pkg|Family!One|default\nPkg|Family!Two|default\n")
        with mock.patch.object(host, "registered_app", return_value=registration):
            self.supervise("--no-reopen")
        host.activation.assert_not_called()
        self.opened.assert_not_called()
        self.assertEqual(self.fake.plugin_add_executed, 1)

    def test_already_closed_does_not_launch_desktop(self):
        self.quit()
        self.supervise()
        self.opened.assert_not_called()
        self.assertNotIn("Quit Desktop", self.console)

    def test_already_current_is_live_verify_only(self):
        self.fake.installed_version = fixture.TARGET
        self.fake.market_root = str(self.artifact)
        self.seed_target_cache()
        self.supervise()
        self.assert_no_switch()
        self.assertFalse(list(self.output.glob("*.zip")))
        self.assertNotIn("Quit Desktop", self.console)

    def test_new_state_before_mutation_blocks_switch(self):
        real_apply = U.apply

        def change(*args, **kwargs):
            self.state.write_bytes(b"unexpected new state")
            return real_apply(*args, **kwargs)

        with mock.patch.object(U, "apply", change):
            self.supervise(expected=2)
        self.assert_no_switch()
        self.supervise()
        self.assertTrue((self.output / "guard-data-2.zip").exists())

    def test_unexpected_data_change_after_success_blocks_every_verification(self):
        real = self.fake.run
        original = self.state.read_bytes()

        def run(argv, *args):
            result = real(argv, *args)
            if argv[1:3] == ["plugin", "add"]:
                self.state.write_bytes(b"unexpected change during apply")
            return result

        self.patch(U, "_run_command", run)
        self.supervise(expected=2)
        self.assertIn("No automatic restore", self.console)
        self.assertNotIn("Safe to open", self.console)
        self.assertFalse((self.output / "one-exit-data.json").exists())
        self.assertEqual(self.read("one-exit-result.json")["stage"], "data_check")
        archive = self.output / "guard-data-1.zip"
        before = U.base.sha(archive), U.base.sha(self.output / U.APPLY_NAME)
        for option in ("--verify", "--resume"):
            self.assertEqual(self.main(option), 2)
            self.assertIn("--one-exit", self.last_stderr())
        self.supervise(expected=2)
        self.assertEqual(self.state.read_bytes(), b"unexpected change during apply")
        with zipfile.ZipFile(archive) as stream:
            self.assertEqual(stream.read("state"), original)
        self.state.write_bytes(original)
        self.supervise()
        self.assertEqual(self.fake.plugin_add_executed, 1)
        self.assertEqual(before, (U.base.sha(archive), U.base.sha(self.output / U.APPLY_NAME)))
        self.opened.assert_not_called()

    def test_completed_check_preserves_subsequent_live_changes(self):
        with mock.patch.object(once.backup, "_snapshot", wraps=once.backup._snapshot) as snapshot:
            self.supervise()
            # One archive pass, one comparison before switching and one afterwards.
            self.assertEqual(snapshot.call_count, 3)
        live = b"new legitimate state after reopening"
        self.state.write_bytes(live)
        receipt = self.read("one-exit-data.json")
        self.assertEqual(receipt["tree_sha256"], self.read("guard-data-1.json")["tree_sha256"])
        with mock.patch.object(once.backup, "_snapshot", side_effect=AssertionError("rescan")):
            self.supervise()
            self.assertEqual(self.main("--verify"), 0)
        self.assertEqual(self.state.read_bytes(), live)
        self.assertEqual(self.read("one-exit-data.json"), receipt)
        self.opened.assert_called_once()

    def test_substituted_check_or_missing_marker_is_not_a_manual_install(self):
        self.supervise("--no-reopen")
        check = self.output / "one-exit-data.json"
        raw = check.read_bytes()
        check.write_text("{}")
        self.supervise(expected=2)
        self.assertEqual(self.main("--verify"), 2)
        check.write_bytes(raw)
        (self.output / once.MARKER).unlink()
        self.supervise(expected=2)
        self.assertEqual(self.main("--resume"), 2)
        self.assertEqual(self.fake.plugin_add_executed, 1)
        self.opened.assert_not_called()

    def test_interrupted_data_receipt_recovers_without_reinstall(self):
        write = U.base._write_durable_new

        def fail(path, payload):
            if path.name == "one-exit-data.json":
                raise OSError("out of space")
            return write(path, payload)

        with mock.patch.object(U.base, "_write_durable_new", fail):
            self.supervise(expected=2)
        self.opened.assert_not_called()
        self.assertFalse((self.output / "verify.json").exists())
        self.supervise()
        self.assertEqual(self.fake.plugin_add_executed, 1)
        self.assertEqual(len(list(self.output.glob("*.zip"))), 1)

    def test_host_returned_during_backup(self):
        capture = once.backup.capture

        def early(*args):
            result = capture(*args)
            self.host_status = fixture.inventory_result("running", desktop_pids=(750,))
            return result

        with mock.patch.object(once.backup, "capture", early):
            self.supervise(expected=1)
        self.assert_no_switch()

    def test_activity_unknown_before_quit_is_not_readiness(self):
        U._runtime_activity.return_value = {"status": "unknown"}
        self.supervise(expected=2)
        self.assertNotIn("Quit Desktop", self.console)
        self.assert_no_switch()

    def test_transient_processes_get_fresh_observations_without_another_quit(self):
        changed = {"status": "unknown", "reason": "candidate_ambiguous",
                   "candidates": [{"category": "ambiguous_identity_changed"}]}
        clear = {"status": "clear"}
        U._runtime_activity.side_effect = [changed, clear, clear, changed, clear, changed, clear]
        self.tick = lambda: self.quit() if self.clock >= 3 else None
        self.supervise()
        self.assertEqual(self.console.count("Quit Desktop"), 1)
        self.assertEqual(self.fake.plugin_add_executed, 1)
        self.opened.assert_called_once()

    def test_still_ambiguous_after_bounded_rechecks_blocks_readiness(self):
        U._runtime_activity.return_value = {"status": "unknown", "reason": "candidate_ambiguous",
                                            "candidates": [{"category": "ambiguous_identity_changed"}]}
        self.supervise(expected=2)
        self.assertEqual(U._runtime_activity.call_count, 1 + len(host.RECHECK_DELAYS))
        self.assertNotIn("Quit Desktop", self.console)
        self.assert_no_switch()

    def test_unconfirmed_query_cleanup_while_waiting_cannot_retry_into_success(self):
        U._runtime_activity.side_effect = [{"status": "clear"},
                                           {"status": "unknown", "query_cleanup": "unconfirmed"},
                                           {"status": "clear"}]
        self.supervise(expected=2)
        self.assertIn("cleanup", self.last_stderr())
        self.assertEqual(U._runtime_activity.call_count, 2)
        self.assert_no_switch()

    def test_apply_reobserves_unreadable_process_but_still_requires_absence(self):
        original = U.apply

        def apply(*args, **kwargs):
            observations = [fixture.inventory_result("unknown"), fixture.inventory_result("absent")]
            with mock.patch.object(U, "_host_inventory", side_effect=observations):
                return original(*args, **kwargs)

        self.patch(U, "apply", apply)
        self.supervise()
        self.assertEqual(self.read("apply.json")["host_status_at_swap"], "absent")
        self.assertEqual(self.fake.plugin_add_executed, 1)

    def test_failure_to_enumerate_is_not_a_short_lived_process(self):
        failed = {"status": "unknown", "enumeration": {"status": "failed"}, "counts": {}}
        with mock.patch.object(U, "_host_inventory", return_value=failed):
            self.supervise(expected=2)
        self.assertEqual(self.clock, 1)
        self.assertNotIn("Quit Desktop", self.console)
        self.assert_no_switch()

    def test_reobserved_desktop_is_never_a_clearance(self):
        original = U.apply

        def apply(*args, **kwargs):
            running = fixture.inventory_result("running", desktop_pids=(905,))
            with mock.patch.object(U, "_host_inventory", side_effect=[fixture.inventory_result("unknown"), running]):
                return original(*args, **kwargs)

        self.patch(U, "apply", apply)
        self.supervise(expected=1)
        self.assert_no_switch()

    def test_ambiguous_after_quit_reports_visibility_without_claiming_restart(self):
        self.patch(host, "clients", mock.Mock(side_effect=["running", "absent", "unknown"]))
        self.supervise(expected=2)
        self.assertIn("visibility still unknown", self.last_stderr())
        self.assertNotIn("returned", self.last_stderr())
        self.assertEqual(self.console.count("Quit Desktop"), 1)
        self.assert_no_switch()
        self.assertFalse(list(self.output.glob("*.zip")))

    def test_churn_longer_than_two_seconds_can_clear_before_switch(self):
        changed = fixture.inventory_result("unknown")
        states = [changed] * 5 + [fixture.inventory_result("absent")]
        with mock.patch.object(U, "_host_inventory", side_effect=states) as inventory:
            result = host.desktop_state(str(self.desktop), [], {})
        self.assertEqual(result["status"], "absent")
        self.assertEqual(inventory.call_count, 6)
        self.assertGreater(self.clock - 1, 2)

    def test_recheck_time_budget_is_not_extended_by_slow_queries(self):
        def slow_query():
            self.clock += 7
            return fixture.inventory_result("unknown")

        observe = mock.Mock(side_effect=slow_query)
        self.assertEqual(host._settled_inventory(observe)["status"], "unknown")
        self.assertEqual(observe.call_count, 2)

    def test_verification_unknown_does_not_reopen(self):
        self.probe["reason"] = "probe_cleanup_unknown"
        self.supervise(expected=1)
        self.assertIn("loaded_unknown", self.console)
        self.assertNotIn("Safe to open", self.console)
        self.opened.assert_not_called()

    def test_disabled_is_distinct_from_normal_trust_review(self):
        self.probe["hooks"][1]["enabled"] = False
        self.supervise(expected=1)
        self.assertIn("disabled", self.console)
        self.assertNotIn("Settings > Hooks", self.console)
        self.opened.assert_not_called()

    def test_missing_or_stale_hook_does_not_reopen(self):
        self.probe["hooks"][0]["sourcePath"] = str(self.cache_root / fixture.OLD / "hooks/hooks.json")
        self.supervise(expected=1)
        self.assertIn("restart_required", self.console)
        self.probe["hooks"].pop(0)
        self.supervise(expected=1)
        self.assertIn("hook_inventory_incomplete", self.console)
        self.opened.assert_not_called()
        self.assertEqual(self.fake.plugin_add_executed, 1)

    def test_review_timeout_then_manual_resume_never_reinstalls(self):
        self.pending()
        self.supervise("--review-minutes", "1", expected=1)
        self.assertLessEqual(len(list(self.output.glob("verify*.json"))), 4)
        self.assertIn("Review pending", self.console)
        self.probe["hooks"] = self.trusted_hooks()
        self.supervise()
        self.assertNotIn("Quit Desktop", self.console)
        self.assertEqual(self.fake.plugin_add_executed, 1)
        self.opened.assert_called_once()

    def test_unknown_verified_output_and_mismatched_root_cannot_reopen(self):
        real_verify = U.verify

        def verify(*args):
            result = real_verify(*args)
            result["installed_after"]["market_root"] = str(self.old)
            return result

        self.patch(U, "verify", verify)
        self.supervise(expected=2)
        self.assertIn("do not reinstall", self.console)
        self.opened.assert_not_called()

    def test_one_exit_rejects_wrong_plan_mode_or_data_root(self):
        self.write_plan(schema=U.PLAN_V2, transition_strategy=U.HOT_MODE,
                        old_artifact_dir=str(self.old))
        self.supervise(expected=2)
        self.write_plan(data_dir=str(self.tmp))
        self.supervise(expected=2)
        self.assertFalse(self.output.exists())
        self.assert_no_switch()

    def test_no_duplicate_supervisors_for_same_home(self):
        with host.exclusive(self.daily):
            self.supervise(expected=2)
        self.assert_no_switch()
        self.assertFalse(self.output.exists())
        self.supervise()

    def test_terminal_handoff_releases_lock_and_never_asks_from_parent(self):
        def start(request, tools):
            with host.exclusive(self.daily):
                self.assertEqual(request, "private-terminal")

        with mock.patch.object(once.terminal, "stage", return_value="private-terminal") as stage, \
                mock.patch.object(once.terminal, "launch", side_effect=start):
            self.supervise("--open-terminal", "--no-reopen", "--review-minutes", "0", expected=1)
        self.assertNotIn("Quit Desktop", self.console)
        self.assert_no_switch()
        output, words = stage.call_args.args
        self.assertEqual(output, self.output)
        self.assertNotIn("--open-terminal", words)
        self.assertIn("--one-exit", words)
        self.assertIn("--no-reopen", words)
        self.assertEqual(words[words.index("--review-minutes") + 1], "0")
        self.assertEqual(U.main(words), 0)
        self.opened.assert_not_called()

    def test_failed_external_terminal_does_not_consume_prepare(self):
        with mock.patch.object(once.terminal, "stage", return_value="private-terminal"), \
                mock.patch.object(once.terminal, "launch", side_effect=OSError("fixture failure")):
            self.supervise("--open-terminal", expected=2)
        self.assert_no_switch()
        self.assertIn("Do not quit", self.last_stderr())
        original = U.base.sha(self.output / U.PREPARE_NAME)
        self.supervise()
        self.assertEqual(self.read("apply.json")["prepared_sha256"], original)

    def test_missing_verify_receipt_cannot_trigger_reopen(self):
        real = U.verify

        def discard(*args):
            result = real(*args)
            args[3].unlink()
            return result

        with mock.patch.object(U, "verify", discard):
            self.supervise(expected=2)
        self.assertNotIn("Safe to open", self.console)
        self.opened.assert_not_called()
        self.supervise()
        self.assertEqual(self.fake.plugin_add_executed, 1)

    def test_changed_desktop_path_needs_review_not_a_second_install(self):
        def disappear():
            self.desktop.unlink()
            self.quit()

        self.tick = disappear
        self.supervise(expected=2)
        self.assertIn("moved Desktop", self.last_stderr())
        self.assert_no_switch()

    def test_unsupported_or_unverified_signer_does_not_prompt(self):
        host.activation.side_effect = U.UpgradeError("unverified host")
        self.supervise(expected=2)
        self.assertNotIn("Quit Desktop", self.console)
        self.assert_no_switch()

    def test_no_backup_in_another_checkout(self):
        (self.tmp / ".git").mkdir()
        self.supervise(expected=2)
        self.assert_no_switch()
        self.assertFalse(self.output.exists())

    def test_no_batch_created_inside_retained_marketplace(self):
        self.output = self.old / "batch"
        self.supervise(expected=2)
        self.assertFalse(self.output.exists())
        self.assert_no_switch()

    def test_tampered_source_cannot_reach_swap(self):
        (self.cache_root / fixture.OLD / "hooks/hooks.json").write_text("{}")
        self.supervise(expected=2)
        self.assert_no_switch()
        self.assertNotIn("Quit Desktop", self.console)

    def test_probe_flag_loss_does_not_accidentally_prepare(self):
        with mock.patch.dict(os.environ, {"CG_DAILY_LAUNCHER_PROBE": "1"}):
            self.supervise(expected=2)
        self.assertFalse(self.output.exists())

    def test_auto_open_failure_does_not_repeat_the_swap(self):
        self.opened.side_effect = OSError("mocked launch failure")
        self.supervise()
        self.assertIn("manually", self.console)
        self.assertEqual(self.read("one-exit-result.json")["desktop"], "manual")
        self.supervise()
        self.assertEqual(self.fake.plugin_add_executed, 1)
        self.opened.assert_called_once()

    def test_reopening_during_official_commands_stops_remaining_mutations(self):
        real = self.fake.run

        def run(argv, *args):
            result = real(argv, *args)
            if argv[1:4] == ["plugin", "marketplace", "remove"]:
                self.host_status = fixture.inventory_result("running", desktop_pids=(320,))
            return result

        self.patch(U, "_run_command", run)
        self.supervise(expected=2)
        self.assertEqual(self.fake.plugin_add_executed, 0)
        self.assertFalse(self.fake.registered)
        self.opened.assert_not_called()
        self.supervise()
        self.assertEqual(self.fake.plugin_add_executed, 1)
        self.assertEqual(sum("remove" in call for call in self.fake.calls), 1)


class HostTests(unittest.TestCase):
    def test_pinned_cli_gates_quiet_window_but_sandbox_does_not(self):
        plan = {"desktop_executable": "/test/Desktop", "cli": "/test/cli",
                "sandbox_markers": ["/test/Sandbox"]}
        for name, expected in (("cli", "running"), ("Desktop", "running"),
                               ("Sandbox", "absent"), ("other", "absent")):
            row = {"pid": 42, "ppid": 1, "uid": 501, "executable": "/test/" + name,
                   "identity": "observed"}
            snapshot = {"status": "observed", "source": "darwin-ps-libproc", "rows": [row]}
            with mock.patch.object(host.daily.inventory, "enumerate_processes", return_value=snapshot):
                self.assertEqual(host.clients(plan, {}), expected)

    def test_bad_runtime_transport_cannot_pass_preflight(self):
        fake = {"python": U._interpreter_identity(), "argv": ["other"], "cwd": str(U.ROOT)}
        with mock.patch.object(U, "_probe_run", return_value=fixture.completed([], json.dumps(fake).encode())):
            with self.assertRaises(U.UpgradeError):
                U._probe_launcher_runtime("fixture-shell", ["--one-exit"])
