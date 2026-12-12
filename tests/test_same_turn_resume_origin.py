"""Same-turn inputs cannot borrow tool calls that began before the input."""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_host_terminal_wire as wire

cg = wire.cg


class SameTurnResumeOriginTests(unittest.TestCase):
    def setUp(self):
        self.host = wire.HostTerminalWireTests()
        self.host.setUp()
        self.addCleanup(self.host.doCleanups)
        self.target = self.host.cwd / "source.txt"
        self.host.write_file(self.target, "contents\n")

    def host_event(self, event_type, item, *, turn=None, thread=None):
        self.host.rows.append(self.host.record("event_msg", {
            "type": event_type, "thread_id": thread or self.host.session_id,
            "turn_id": turn or self.host.turn_id, "item": item}))
        self.host.write_rows()

    def started(self, call="read"):
        self.host_event("item_started", {"id": call, "type": "CommandExecution"})

    def user(self, text, **extra):
        item = {"id": "user-input", "type": "UserMessage", "client_id": "client-input",
                "content": [{"type": "text", "text": text, "text_elements": []}]}
        item.update(extra)
        self.host_event("item_completed", item)

    def prepare_resume(self):
        h = self.host
        h.start("请分析已有内容。")
        h.turn_id = "resumed-turn"
        cg.dispatch(h.event("SessionStart", source="compact"))
        return f"切换到新任务。请读取 {self.target}。"

    def submit(self, root):
        cg.dispatch(self.host.event("UserPromptSubmit", prompt=root))

    def finish(self):
        h = self.host
        h.readback("read", self.target, "contents\n")
        result = cg.dispatch(h.event("Stop", last_assistant_message="任务已完成。"))
        state = h.state()
        return result, state, state["requirements"][-1]

    def test_old_call_started_before_same_turn_user_input_is_unknown(self):
        root = self.prepare_resume()
        self.started()
        self.user(root)
        self.submit(root)
        _, state, item = self.finish()
        self.assertIsNone(state["evidence"][-1]["core_origin_prompt_id"])
        self.assertFalse(cg._proof_evidence_current(state, item, state["evidence"][-1]))
        self.assertNotEqual(item["status"], "pass")

    def test_new_call_after_user_input_in_same_turn_can_close(self):
        root = self.prepare_resume()
        self.user(root)
        self.submit(root)
        self.started()
        result, state, item = self.finish()
        self.assertEqual(result, {})
        self.assertEqual(item["status"], "pass")
        self.assertEqual(state["evidence"][-1]["core_origin_prompt_id"], item["prompt_id"])

    def test_missing_or_duplicate_order_anchor_stays_unknown(self):
        for label in ("missing_user", "missing_start", "duplicate_user", "duplicate_start"):
            with self.subTest(label=label):
                self.host.session_id = "test-" + label
                self.host.rows = [self.host.record("session_meta", {
                    "id": self.host.session_id, "session_id": self.host.session_id})]
                self.host.write_rows()
                self.host.turn_id = "initial-" + label
                root = self.prepare_resume()
                if label != "missing_user":
                    self.user(root)
                if label == "duplicate_user":
                    self.user(root, id="second-user")
                self.submit(root)
                if label != "missing_start":
                    self.started()
                if label == "duplicate_start":
                    self.started()
                _, state, item = self.finish()
                self.assertIsNone(state["evidence"][-1]["core_origin_prompt_id"])
                self.assertNotEqual(item["status"], "pass")

    def test_started_after_completed_cannot_prove_call_order(self):
        root = self.prepare_resume()
        self.user(root)
        self.submit(root)
        original = self.host.completed
        def completed_then_started(*args, **kwargs):
            original(*args, **kwargs)
            self.started()
        from unittest import mock
        with mock.patch.object(self.host, "completed", side_effect=completed_then_started):
            _, state, item = self.finish()
        self.assertIsNone(state["evidence"][-1]["core_origin_prompt_id"])
        self.assertNotEqual(item["status"], "pass")

    def test_two_business_inputs_bind_call_to_the_root_before_start(self):
        h = self.host
        old_root = "请分析已有内容。"
        new_root = f"切换到新任务。请读取 {self.target}。"
        h.start(old_root)
        self.user(old_root)
        self.started()
        self.user(new_root, id="new-user")
        self.submit(new_root)
        _, state, item = self.finish()
        origin = state["evidence"][-1]["core_origin_prompt_id"]
        self.assertEqual(origin, state["requirements"][0]["prompt_id"])
        self.assertFalse(cg._proof_evidence_current(state, item, state["evidence"][-1]))
        self.assertNotEqual(item["status"], "pass")

    def test_two_business_inputs_allow_new_call_after_new_root(self):
        h = self.host
        old_root = "请分析已有内容。"
        new_root = f"切换到新任务。请读取 {self.target}。"
        h.start(old_root)
        self.user(old_root)
        self.user(new_root, id="new-user")
        self.submit(new_root)
        self.started()
        result, state, item = self.finish()
        self.assertEqual(result, {})
        self.assertEqual(item["status"], "pass")
        self.assertEqual(state["evidence"][-1]["core_origin_prompt_id"], item["prompt_id"])

    def test_normal_on_then_first_business_turn_stays_unmarked(self):
        h = self.host
        h.start(f"请读取 {self.target}。")
        result, state, item = self.finish()
        self.assertEqual(result, {})
        self.assertEqual(item["status"], "pass")
        self.assertNotIn("preexisting_resume_turn", state["prompts"][-1])

    def test_startup_with_no_business_root_is_not_marked(self):
        h = self.host
        cg.dispatch(h.event("UserPromptSubmit", prompt="context-guard on"))
        h.turn_id = "startup-turn"
        cg.dispatch(h.event("SessionStart", source="compact"))
        self.submit(f"请读取 {self.target}。")
        result, state, item = self.finish()
        self.assertEqual(result, {})
        self.assertEqual(item["status"], "pass")
        self.assertNotIn("preexisting_resume_turn", state["prompts"][-1])

    def test_resume_without_new_user_input_keeps_cross_turn_completion(self):
        h = self.host
        h.start(f"请读取 {self.target}。")
        h.turn_id = "resumed"
        cg.dispatch(h.event("SessionStart", source="compact"))
        result, _, item = self.finish()
        self.assertEqual(result, {})
        self.assertEqual(item["status"], "pass")


if __name__ == "__main__":
    unittest.main()
