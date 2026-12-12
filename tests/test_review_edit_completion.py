"""Edit effect verification at ordinary and explicit completion boundaries."""

import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_host_terminal_wire as wire  # noqa: E402

cg = wire.cg


class EditCompletionReviewTests(unittest.TestCase):
    def setUp(self):
        self.host = wire.HostTerminalWireTests()
        self.host.setUp()
        self.addCleanup(self.host.doCleanups)
        self.target = self.host.cwd / "target.txt"
        self.host.write_file(self.target, "before\n")

    def start(self, profile="on"):
        with mock.patch.object(cg.secrets, "token_urlsafe", return_value="fixture-token"):
            cg.dispatch(self.host.event("UserPromptSubmit", prompt=f"context-guard {profile}"))
            cg.dispatch(self.host.event("UserPromptSubmit", prompt=f"请修改 {self.target}。"))

    def stop(self, text="任务已完成。"):
        return cg.dispatch(self.host.event("Stop", last_assistant_message=text))

    def stage(self, evidence):
        return cg.stage_private_checkpoint(
            self.host.root / "private", self.host.session_id, self.host.turn_id,
            "fixture-token", [f"R001={evidence}"], [])

    def test_read_only_cannot_close_edit_in_both_profiles(self):
        for profile in ("on", "strict"):
            with self.subTest(profile=profile):
                self.host.session_id = "session-" + profile
                self.host.rows = [self.host.record("session_meta", {
                    "id": self.host.session_id, "session_id": self.host.session_id})]
                self.host.write_rows()
                self.start(profile)
                self.host.readback("read", self.target, "before\n")
                self.stop()
                state = self.host.state()
                self.assertEqual(state["requirements"][0]["status"], "pending")
                self.assertNotEqual(state["decision_log"][-1]["outcome"], "auto_complete_verified")

    def test_matching_host_edit_then_read_closes_silently(self):
        self.start()
        self.host.patch("edit", self.target, "before\n", "after\n")
        self.host.readback("read", self.target, "after\n")
        self.assertEqual(self.stop(), {})
        self.assertEqual(self.host.state()["requirements"][0]["status"], "pass")

    def test_read_before_edit_and_matching_readback_complete_silently(self):
        self.start()
        self.host.readback("before", self.target, "before\n")
        self.host.patch("edit", self.target, "before\n", "after\n")
        self.host.readback("after", self.target, "after\n")
        self.assertEqual(self.stop(), {})
        state = self.host.state()
        self.assertEqual(state["requirements"][0]["status"], "pass")
        self.assertEqual(state["work_units"][0]["status"], "completed")

    def test_multiple_post_edit_readbacks_remain_ambiguous(self):
        self.start()
        self.host.readback("before", self.target, "before\n")
        self.host.patch("edit", self.target, "before\n", "after\n")
        self.host.readback("after-one", self.target, "after\n")
        self.host.readback("after-two", self.target, "after\n")
        self.assertEqual(self.stop().get("decision"), "block")
        state = self.host.state()
        self.assertEqual(state["requirements"][0]["status"], "pending")
        self.assertIn("evidence_ambiguous", state["decision_log"][-1]["reason_codes"])

    def test_conflicting_post_edit_reads_do_not_certify(self):
        self.start()
        self.host.readback("before", self.target, "before\n")
        self.host.patch("edit", self.target, "before\n", "after\n")
        self.host.readback("after-one", self.target, "after\n")
        self.host.write_file(self.target, "other\n")
        self.host.readback("after-two", self.target, "other\n")
        self.stop()
        self.assertEqual(self.host.state()["requirements"][0]["status"], "pending")

    def test_failed_host_edit_does_not_select_readback(self):
        self.start()
        self.host.readback("before", self.target, "before\n")
        self.host.patch("failed-edit", self.target, "before\n", "after\n", status="failed")
        self.host.readback("after", self.target, "after\n")
        self.stop()
        self.assertEqual(self.host.state()["requirements"][0]["status"], "pending")

    def test_two_reads_without_edit_cannot_certify(self):
        self.start()
        self.host.readback("before-one", self.target, "before\n")
        self.host.readback("before-two", self.target, "before\n")
        self.stop()
        self.assertEqual(self.host.state()["requirements"][0]["status"], "pending")

    def test_edit_of_different_file_does_not_select_readback(self):
        other = self.host.cwd / "other.txt"
        self.host.write_file(other, "before\n")
        self.start()
        self.host.readback("before", self.target, "before\n")
        self.host.patch("edit-other", other, "before\n", "after\n")
        self.host.readback("after", self.target, "before\n")
        self.stop()
        self.assertEqual(self.host.state()["requirements"][0]["status"], "pending")

    def test_incomplete_work_is_not_reported_as_must_repeat(self):
        self.start()
        self.host.readback("read", self.target, "before\n")
        self.assertEqual(self.stop("已读取，修改尚未完成。"), {})
        self.assertEqual(self.host.state()["requirements"][0]["status"], "pending")

    def test_edit_reverted_before_post_cannot_close(self):
        self.start()
        self.host.readback("before", self.target, "before\n")
        real_completed = self.host.completed
        def revert(*args, **kwargs):
            real_completed(*args, **kwargs)
            self.host.write_file(self.target, "before\n")
        with mock.patch.object(self.host, "completed", side_effect=revert):
            self.host.patch("edit", self.target, "before\n", "after\n")
        self.host.readback("after", self.target, "before\n")
        self.stop()
        state = self.host.state()
        self.assertEqual(state["requirements"][0]["status"], "pending")
        self.assertFalse(any(row.get("predicate") == "state_matches"
                             and row.get("certifiable")
                             for row in state["decision_log"][-1]["core_projections"]))

    def test_target_changed_after_checkpoint_application_rolls_back(self):
        self.start()
        self.host.patch("edit", self.target, "before\n", "after\n")
        self.host.readback("read", self.target, "after\n")
        initial = self.host.state()
        original = cg.apply_checkpoint
        calls = []
        def apply_then_replace(state, checkpoint, turn):
            result = original(state, checkpoint, turn)
            self.host.write_file(self.target, "before\n")
            calls.append(True)
            return result
        with mock.patch.object(cg, "apply_checkpoint", side_effect=apply_then_replace):
            result = self.stop()
        self.assertTrue(calls)
        self.assertFalse(result.get("continue"))
        state = self.host.state()
        self.assertEqual(state["requirements"], initial["requirements"])
        self.assertEqual(state["work_units"], initial["work_units"])
        self.assertEqual(state["proofs"], initial["proofs"])
        self.assertEqual(state["response_delivery"], initial["response_delivery"])
        self.assertIn("edit_target_changed_before_commit",
                      state["decision_log"][-1]["reason_codes"])

    def test_target_changed_after_explicit_checkpoint_rolls_back(self):
        self.start()
        self.host.patch("edit", self.target, "before\n", "after\n")
        self.host.readback("read", self.target, "after\n")
        self.stage("E0002")
        initial = self.host.state()
        original = cg.apply_checkpoint
        calls = []
        def apply_then_replace(state, checkpoint, turn):
            result = original(state, checkpoint, turn)
            self.host.write_file(self.target, "before\n")
            calls.append(True)
            return result
        with mock.patch.object(cg, "apply_checkpoint", side_effect=apply_then_replace):
            result = self.stop()
        self.assertTrue(calls)
        self.assertFalse(result.get("continue"))
        state = self.host.state()
        self.assertEqual(state["requirements"], initial["requirements"])
        self.assertEqual(state["work_units"], initial["work_units"])
        self.assertEqual(state["response_delivery"], initial["response_delivery"])
        self.assertIn("edit_target_changed_before_commit",
                      state["decision_log"][-1]["reason_codes"])

    def test_target_changed_after_ordinary_retirement_rolls_back(self):
        command = self.host.readback_command(self.target)
        root = (f'已知 "{self.target}" 的原内容恰好为 before 加一个换行。'
                '请把它改为恰好 after 加一个换行；'
                f'然后调用 `{command}` 完整回读并报告内容。')
        self.host.start(root)
        self.host.patch("edit", self.target, "before\n", "after\n")
        self.host.readback("read", self.target, "after\n")
        initial = self.host.state()
        original = cg.retire_verified_ordinary_core_result
        calls = []
        def retire_then_replace(*args, **kwargs):
            result = original(*args, **kwargs)
            if result:
                self.host.write_file(self.target, "before\n")
                calls.append(True)
            return result
        final = ("已完成修改。实际文件内容恰好为 after 加一个换行。"
                 "我实际回读当前文件得到 after 加一个换行。")
        with mock.patch.object(cg, "retire_verified_ordinary_core_result",
                               side_effect=retire_then_replace):
            result = self.stop(final)
        self.assertTrue(calls)
        self.assertFalse(result.get("continue"))
        state = self.host.state()
        self.assertEqual(state["requirements"], initial["requirements"])
        self.assertEqual(state["response_delivery"], initial["response_delivery"])
        self.assertIn("edit_target_changed_before_commit",
                      state["decision_log"][-1]["reason_codes"])

    def test_test_before_last_edit_does_not_certify_combined_requirement(self):
        target = self.host.root_target(self.target)
        root = f"请修改 {target}，并运行 {target} 的测试。"
        self.host.start(root)
        self.host.command("test-before", f"pytest {self.target}", stdout="1 passed\n")
        self.host.patch("edit", self.target, "before\n", "after\n")
        self.host.readback("read", self.target, "after\n")
        self.stop("修改和测试已完成。")
        row = next(r for r in self.host.state()["decision_log"][-1]["core_projections"]
                   if r["predicate"] == "edit_and_test")
        self.assertEqual(row["predicate_state"], "insufficient")
        self.assertFalse(row["certifiable"])

    def test_test_after_last_edit_certifies_combined_requirement(self):
        target = self.host.root_target(self.target)
        root = f"请修改 {target}，并运行 {target} 的测试。"
        self.host.start(root)
        self.host.patch("edit", self.target, "before\n", "after\n")
        self.host.readback("read", self.target, "after\n")
        self.host.command("test-after", f"pytest {self.target}", stdout="1 passed\n")
        self.stop("修改和测试已完成。")
        row = next(r for r in self.host.state()["decision_log"][-1]["core_projections"]
                   if r["predicate"] == "edit_and_test")
        self.assertEqual(row["predicate_state"], "satisfied")
        self.assertTrue(row["certifiable"])

    def test_read_only_cannot_stage_explicit_checkpoint(self):
        self.start()
        self.host.readback("read", self.target, "before\n")
        with self.assertRaisesRegex(ValueError, "no verified current edit result"):
            self.stage("E0001")
        self.assertEqual(self.host.state()["requirements"][0]["status"], "pending")

    def test_changed_file_after_readback_cannot_complete(self):
        self.start()
        self.host.patch("edit", self.target, "before\n", "after\n")
        self.host.readback("read", self.target, "after\n")
        self.host.write_file(self.target, "before\n")
        self.stop()
        self.assertEqual(self.host.state()["requirements"][0]["status"], "pending")

    def test_changed_file_after_readback_cannot_retire_edit_and_report(self):
        command = self.host.readback_command(self.target)
        root = (f'已知 "{self.target}" 的原内容恰好为 before 加一个换行。'
                '请把它改为恰好 after 加一个换行；'
                f'然后调用 `{command}` 完整回读并报告内容。')
        self.host.start(root)
        self.host.patch("edit", self.target, "before\n", "after\n")
        self.host.readback("read", self.target, "after\n")
        self.host.write_file(self.target, "before\n")
        self.stop("已完成修改。实际文件内容恰好为 after 加一个换行。"
                  "我实际回读当前文件得到 after 加一个换行。")
        self.assertEqual(self.host.state()["requirements"][0]["status"], "pending")

    def test_changed_file_after_staging_invalidates_checkpoint(self):
        self.start()
        self.host.patch("edit", self.target, "before\n", "after\n")
        self.host.readback("read", self.target, "after\n")
        self.stage("E0002")
        self.host.write_file(self.target, "before\n")
        result = self.stop()
        self.assertEqual(result.get("decision"), "block")
        self.assertEqual(self.host.state()["requirements"][0]["status"], "pending")

    def test_real_edit_can_stage_explicit_checkpoint(self):
        self.start()
        self.host.patch("edit", self.target, "before\n", "after\n")
        self.host.readback("read", self.target, "after\n")
        self.stage("E0002")
        self.assertEqual(self.stop(), {})
        self.assertEqual(self.host.state()["requirements"][0]["status"], "pass")


class HostDiffPostimageTests(unittest.TestCase):
    def test_single_and_multiple_hunks_validate_exact_position_and_context(self):
        single = "@@ -1,2 +1,2 @@\n head\n-before\n+after\n"
        self.assertTrue(cg._host_diff_postimage_matches(single, b"head\nafter\n"))
        for output in (b"head\nbefore\n", b"wrong\nafter\n", b"after\nhead\n"):
            self.assertFalse(cg._host_diff_postimage_matches(single, output))
        multi = "@@ -1 +1 @@\n-before\n+after\n@@ -3 +3 @@\n-old\n+new\n"
        self.assertTrue(cg._host_diff_postimage_matches(multi, b"after\nmiddle\nnew\n"))
        self.assertFalse(cg._host_diff_postimage_matches(multi, b"after\nmiddle\nold\n"))

    def test_ambiguous_or_malformed_hunks_remain_unknown(self):
        for diff in (
            "@@ -1,2 +1,2 @@\n-before\n+after\n",
            "@@ -1 +1 @@\n-before\n+after\n\\ No newline at end of file\n",
            "@@ -1 +1 @@\n-before\n+after\n@@ -1 +1 @@\n-before\n+after\n",
            "@@ -1 +1 @@\n-before\n+after\ninvalid\n",
        ):
            with self.subTest(diff=diff):
                self.assertFalse(cg._host_diff_postimage_matches(diff, b"after\n"))
        self.assertFalse(cg._host_diff_postimage_matches(
            "@@ -1 +1 @@\n-before\n+after\n", b"\xff"))
        self.assertFalse(cg._host_diff_postimage_matches(
            "@@ -1 +1 @@\n-before\n+after\n", b"after"))
        self.assertTrue(cg._host_diff_postimage_matches(
            "@@ -1 +1 @@\r\n-before\r\n+after\r\n", b"after\r\n"))
        self.assertTrue(cg._host_diff_postimage_matches(
            "@@ -1 +1 @@\n-before\n+after\n", b"after\nunchanged"))


if __name__ == "__main__":
    unittest.main()
