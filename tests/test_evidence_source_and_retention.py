"""Source, retention and input consistency for ordinary evidence."""
import copy
import os
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_host_terminal_wire as wire

cg = wire.cg


class EvidenceSourceAndRetentionTests(unittest.TestCase):
    def setUp(self):
        self.wire = wire.HostTerminalWireTests()
        self.wire.setUp()
        self.addCleanup(self.wire.doCleanups)
        self.target = self.wire.cwd / "alpha.txt"
        self.wire.write_file(self.target, "off\n")

    def stop(self):
        return cg.dispatch(self.wire.event("Stop", last_assistant_message="任务已完成。"))

    def test_old_turn_result_cannot_prove_new_requirement_in_either_path(self):
        h = self.wire
        h.start("请分析代码。")
        old_turn = h.turn_id
        h.turn_id = "next"
        cg.dispatch(h.event("UserPromptSubmit", prompt=f"切换到新任务。请读取 {self.target}。"))
        h.turn_id = old_turn
        h.readback("late", self.target, "off\n")
        h.turn_id = "next"
        state = h.state()
        item = state["requirements"][-1]
        evidence = state["evidence"][-1]
        self.assertFalse(cg._proof_evidence_current(state, item, evidence))
        obligation = item["verification_contract"]["obligations"][0]
        manifest = {"protocol_version": cg.PROOF_PROTOCOL_VERSION,
                    "item_id": item["id"], "obligation_id": obligation["id"],
                    "evidence_ids": [evidence["id"]], "surface": obligation["surface"],
                    "subject_ids": obligation["subject_ids"]}
        with self.assertRaisesRegex(ValueError, "unknown or stale source"):
            cg.normalize_proof_manifest(state, manifest)
        checkpoint = cg.private_checkpoint(state, {item["id"]: [evidence["id"]]}, {})
        self.assertTrue(any("stale source" in row for row in cg.checkpoint_issues(state, checkpoint)))
        self.stop()
        self.assertNotEqual(h.state()["requirements"][-1]["status"], "pass")
        h.readback("current", self.target, "off\n")
        self.assertEqual(self.stop(), {})
        self.assertEqual(h.state()["requirements"][-1]["status"], "pass")

    def test_untyped_read_result_keeps_old_turn_attribution(self):
        h = self.wire
        h.start("请分析代码。")
        old_turn = h.turn_id
        h.turn_id = "new"
        cg.dispatch(h.event("UserPromptSubmit", prompt=f"切换到新任务。请读取 {self.target}。"))
        h.turn_id = old_turn
        cg.dispatch(h.event("PostToolUse", tool_name="mcp__fs__read_text_file",
                            tool_input={"path": str(self.target)},
                            tool_response={"success": True, "content": "off\n"}))
        h.turn_id = "new"
        state = h.state()
        evidence = state["evidence"][-1]
        self.assertNotIn("core_observation", evidence)
        self.assertTrue(evidence["readback_subjects"])
        self.assertFalse(cg._proof_evidence_current(state, state["requirements"][-1], evidence))
        self.stop()
        self.assertNotEqual(h.state()["requirements"][-1]["status"], "pass")

    def test_unattributed_old_proof_cannot_create_new_certification(self):
        h = self.wire
        h.start(f"请读取 {self.target}。")
        h.readback("read", self.target, "off\n")
        state = h.state()
        item = state["requirements"][0]
        evidence = state["evidence"][-1]
        evidence.pop("core_origin_prompt_id")
        evidence.pop("core_observation")
        self.assertFalse(cg._proof_evidence_current(state, item, evidence))
        item["status"] = "pass"
        self.assertTrue(cg._proof_evidence_current(state, item, evidence))

    def test_child_same_filename_does_not_prove_new_parent_requirement(self):
        h = self.wire
        h.start(f"请读取 {self.target}。")
        cg.dispatch(h.event("SubagentStart", agent_id="child", agent_type="worker"))
        h.turn_id = "next"
        cg.dispatch(h.event("UserPromptSubmit", prompt=f"切换到新任务。请读取 {self.target}。"))
        cg.dispatch(h.event("PostToolUse", agent_id="child", tool_name="mcp__fs__read_text_file",
                            tool_input={"path": str(self.target)},
                            tool_response={"success": True, "content": "off\n"}))
        state = h.state()
        evidence, item = state["evidence"][-1], state["requirements"][-1]
        self.assertEqual(evidence["origin"], "subagent")
        self.assertNotIn(item["id"], state["agents"][0]["requirement_ids"])
        self.assertFalse(cg._proof_evidence_current(state, item, evidence))
        self.stop()
        self.assertNotEqual(h.state()["requirements"][-1]["status"], "pass")
        h.readback("parent-read", self.target, "off\n")
        self.assertEqual(self.stop(), {})
        self.assertEqual(h.state()["requirements"][-1]["status"], "pass")

    def test_unique_child_with_preexisting_root_can_corroborate(self):
        h = self.wire
        h.start(f"请读取 {self.target}。")
        cg.dispatch(h.event("SubagentStart", agent_id="child", agent_type="worker"))
        cg.dispatch(h.event("PostToolUse", agent_id="child", tool_name="mcp__fs__read_text_file",
                            tool_input={"path": str(self.target)},
                            tool_response={"success": True, "content": "off\n"}))
        state = h.state()
        self.assertTrue(cg._proof_evidence_current(state, state["requirements"][0], state["evidence"][-1]))
        cg.dispatch(h.event("SubagentStop", agent_id="child", agent_type="worker",
                            last_assistant_message="Outcome: done. Evidence: read. Validation: read. Limitations: none. Next: parent."))
        self.assertEqual(self.stop(), {})
        self.assertEqual(h.state()["requirements"][0]["status"], "pass")

    def test_compact_new_turn_preserves_typed_host_readback(self):
        h = self.wire
        command = h.readback_command(self.target)
        shell = "PowerShell" if os.name == "nt" else "Bash"
        h.start(f"请用宿主 {shell} 调用 `{command}` 完整回读该文件。")
        h.turn_id = "resumed"
        cg.dispatch(h.event("SessionStart", source="compact"))
        h.readback("resumed-read", self.target, "off\n")
        self.stop()
        rows = h.state()["decision_log"][-1]["core_projections"]
        self.assertTrue(any(row["predicate"] == "readback_complete"
                            and row["predicate_state"] == "satisfied" for row in rows))

    def test_prior_turn_read_is_only_history_for_new_read_requirement(self):
        h = self.wire
        h.start(f"请先读取 {self.target}。")
        old_turn = h.turn_id
        h.turn_id = "next"
        command = h.readback_command(self.target)
        shell = "PowerShell" if os.name == "nt" else "Bash"
        cg.dispatch(h.event("UserPromptSubmit", prompt=f"请用宿主 {shell} 调用 `{command}` 完整回读该文件。"))
        h.turn_id = old_turn
        h.readback("late-prior", self.target, "off\n")
        h.turn_id = "next"
        self.stop()
        state = h.state()
        prior = state["evidence"][-1]
        self.assertNotEqual(prior["core_origin_prompt_id"], state["requirements"][-1]["prompt_id"])
        rows = state["decision_log"][-1]["core_projections"]
        self.assertFalse(any(row["predicate"] == "readback_complete"
                             and row["predicate_state"] == "satisfied" for row in rows))
        h.readback("new-read", self.target, "off\n")
        self.stop()
        rows = h.state()["decision_log"][-1]["core_projections"]
        self.assertTrue(any(row["predicate"] == "readback_complete"
                            and row["predicate_state"] == "satisfied" for row in rows))

    def test_later_turn_in_same_unit_can_prove_original_requirement(self):
        h = self.wire
        h.start(f"请读取 {self.target}。")
        h.turn_id = "continuation"
        cg.dispatch(h.event("UserPromptSubmit", prompt="请继续当前任务。"))
        h.readback("later", self.target, "off\n")
        state = h.state()
        item = state["requirements"][0]
        self.assertTrue(cg._proof_evidence_current(state, item, state["evidence"][-1]))
        self.assertTrue(cg.derive_ordinary_proofs(state))

    def test_separate_turn_probe_never_certifies_a_test_run(self):
        from tests.test_incident_library_regression import CaseFixture

        fixture = CaseFixture("separate-probe")
        suite = Path(fixture.root) / "suite.py"
        suite.write_text("def test_ok(): assert True", encoding="utf-8")
        fixture.prompt(f'继续执行，运行 "{suite}" 的测试。')
        fixture.ready_file(suite)
        state = fixture.state()
        probe = state["evidence"][-1]
        self.assertIsNone(probe["core_origin_prompt_id"])
        self.assertFalse(cg._proof_evidence_current(state, state["requirements"][0], probe))
        # A result with no source cannot become a test-pass fact either.
        fixture.after("exec_command", {"cmd": f'python -m pytest "{suite}"'},
                      {"exit_code": 0, "output": "1 passed"})
        result = fixture.stop("任务完成。")
        self.assertEqual(result.get("decision"), "block")
        self.assertTrue(fixture.state()["open_items"])
        self.assertEqual(fixture.stop("任务完成。"), {})

    def test_multiple_roots_in_one_turn_are_not_assigned_arbitrarily(self):
        h = self.wire
        h.start(f"请读取 {self.target}。")
        cg.dispatch(h.event("UserPromptSubmit", prompt="请继续当前任务。"))
        h.readback("ambiguous", self.target, "off\n")
        state = h.state()
        self.assertIsNone(state["evidence"][-1]["core_origin_prompt_id"])
        self.assertFalse(cg._proof_evidence_current(state, state["requirements"][0], state["evidence"][-1]))

    def test_proof_reference_survives_rotation_and_old_dangling_can_recover(self):
        h = self.wire
        other = h.cwd / "beta.txt"
        h.write_file(other, "beta\n")
        h.start(f"请读取 {self.target}。")
        h.turn_id = "next"
        cg.dispatch(h.event("UserPromptSubmit", prompt=f"请读取 {other}。"))
        h.readback("first", self.target, "off\n")
        self.stop()
        state = h.state()
        old_id = state["proofs"][0]["evidence_ids"][0]
        with mock.patch.object(cg, "EVIDENCE_LIMIT", 2):
            for i in range(3):
                cg.dispatch(h.event("PostToolUse", tool_name="exec_command", tool_use_id=f"noise-{i}",
                                    tool_input={"cmd": "echo ok"},
                                    tool_response={"exit_code": 0, "output": "ok"}))
        self.assertIn(old_id, {row["id"] for row in h.state()["evidence"]})
        # Simulate an older state in which retention already discarded it.
        state = h.state()
        state["evidence"] = [row for row in state["evidence"] if row["id"] != old_id]
        item = state["requirements"][0]
        self.assertTrue(cg.unresolved_proof_obligations(state).get(item["id"]))
        old_proof = copy.deepcopy(state["proofs"][0])
        directory = cg.data_root() / "sessions-v2" / h.session_id
        with cg.session_lock(directory):
            cg.save_state(directory, state)
        h.readback("replacement", self.target, "off\n")
        state = h.state()
        generated = cg.derive_ordinary_proofs(state)
        self.assertTrue(any(p["item_id"] == item["id"] for p in generated))
        h.readback("second", other, "beta\n")
        self.assertEqual(self.stop(), {})
        reloaded = h.state()
        self.assertFalse(cg.unresolved_proof_obligations(reloaded).get(item["id"]))
        self.assertIn(old_proof, reloaded["proofs"])
        self.assertEqual(reloaded["open_items"], [])

    def test_equivalent_shell_fields_and_conflicts(self):
        command = f"cat {self.target}"
        subjects = cg.read_input_subject_ids("exec_command", {"command": command})
        self.assertTrue(subjects)
        self.assertEqual(subjects, cg.read_input_subject_ids("exec_command", {"cmd": command}))
        self.assertEqual(subjects, cg.read_input_subject_ids("exec_command", {"cmd": command, "command": command}))
        self.assertEqual([], cg.read_input_subject_ids("exec_command", {"cmd": command, "command": "echo ok"}))
        self.assertIsNone(cg._shell_command({"cmd": command, "command": "echo ok"}))
        h = self.wire
        h.start(f"请读取 {self.target}。")
        cg.dispatch(h.event("PostToolUse", tool_name="exec_command",
                            tool_input={"cmd": command},
                            tool_response={"exit_code": 0, "output": "off\n"}))
        self.assertEqual(self.stop(), {})
        self.assertEqual(h.state()["requirements"][0]["status"], "pass")


if __name__ == "__main__":
    unittest.main()
