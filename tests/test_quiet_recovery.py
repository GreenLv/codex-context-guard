"""Bounded event cost, prompt freshness and redaction at real output boundaries."""
import json
import sys
import unittest
from unittest import mock

from tests import test_host_terminal_wire as wire

cg = wire.cg


class QuietRecoveryTests(unittest.TestCase):
    def setUp(self):
        self.h = wire.HostTerminalWireTests()
        self.h.setUp()
        self.addCleanup(self.h.doCleanups)
        self.h.start("请读取 report.txt 文件。")
        self.directory = self.h.root / "private" / "sessions-v2" / self.h.session_id

    def test_recovery_reuses_verified_sources_without_changing_output(self):
        for i in range(6):
            cg.dispatch(self.h.event("UserPromptSubmit", prompt=f"继续读取 data-{i}.txt。"))
        state = self.h.state()
        with mock.patch.object(cg, "read_prompt_record", wraps=cg.read_prompt_record) as read:
            packet = cg.recovery_packet(self.directory, state)
        self.assertLessEqual(read.call_count, 2 * len(state["prompts"]))
        self.assertLessEqual(len(packet), cg.RECOVERY_CHAR_LIMIT)
        with mock.patch.object(cg.EvaluationContext, "_PROJECTION_BUDGET_BYTES", 0):
            self.assertEqual(cg.recovery_packet(self.directory, state), packet)

    def test_recovery_swapped_root_does_not_publish(self):
        state = self.h.state()
        source = self.directory / state["prompts"][-1]["file"]
        pack = cg._pack_recovery_sections

        def change(*args):
            result = pack(*args)
            source.write_bytes(b"{}")
            return result

        with mock.patch.object(cg, "_pack_recovery_sections", change), \
                mock.patch.object(cg, "atomic_write_json") as write:
            with self.assertRaises(cg.StateIntegrityError):
                cg.write_recovery(self.directory, state, "test")
            write.assert_not_called()

    def test_unsupported_tool_never_scans_and_still_records(self):
        with mock.patch.object(cg, "_host_transcript_items") as read:
            result = cg.dispatch(self.h.event(
                "PostToolUse", tool_name="mcp__fixture__read", tool_input={},
                tool_use_id="unrelated", tool_response="completed"))
            read.assert_not_called()
        self.assertEqual(result, {})
        self.assertEqual(self.h.state()["evidence"][-1]["tool"], "mcp__fixture__read")

    def test_deadline_applies_inside_one_long_nonterminal_row(self):
        raw = b'{"type":"response_item","payload":[' + b'0,' * 5000 + b'0]}'
        self.assertTrue(cg._oversized_host_record_skippable(raw))
        with mock.patch.object(cg.time, "monotonic", side_effect=[0.0, 2.0]):
            self.assertFalse(cg._oversized_host_record_skippable(raw, deadline=1.0))

    def test_stream_checks_entire_33_mib_snapshot_and_conflicts(self):
        self.h.completed("call", {"type": "CommandExecution"})
        state = self.h.state()
        event = self.h.event("PostToolUse", tool_use_id="call")
        scan = cg._host_transcript_items
        row = json.dumps({"type": "response_item", "payload": "a" * (512 * 1024)}).encode() + b"\n"
        with self.h.transcript.open("ab") as handle:
            for _ in range(66):
                handle.write(row)
        self.assertEqual(len(scan(state, event)), 1)
        with mock.patch.object(cg, "HOST_TRANSCRIPT_SCAN_SECONDS", 0):
            self.assertEqual(scan(state, event), [])
        with mock.patch.object(cg, "HOST_TRANSCRIPT_LIMIT", self.h.transcript.stat().st_size - 1):
            self.assertEqual(scan(state, event), [])
        with self.h.transcript.open("ab") as handle:
            handle.write(json.dumps(self.h.rows[-1]).encode() + b"\n")
        self.assertEqual(scan(state, event), [])

    def test_append_while_streaming_or_torn_record_stays_unknown(self):
        self.h.completed("call", {"type": "CommandExecution"})
        state = self.h.state()
        event = self.h.event("PostToolUse", tool_use_id="call")
        decode = cg._host_strict_json_loads

        def append(text):
            with self.h.transcript.open("ab") as handle:
                handle.write(b"{")
            return decode(text)

        with mock.patch.object(cg, "_host_strict_json_loads", append):
            self.assertEqual(cg._host_transcript_items(state, event), [])
        self.assertEqual(cg._host_transcript_items(state, event), [])

    def test_sensitive_structured_nested_and_legacy_output(self):
        marker = "SYNTHETIC_HIDDEN_VALUE"
        fields = {"Cookie": ["id=" + marker], "SET-cookie": {"key": marker},
                  "session_token": marker, "Token": marker, "token_count": 23,
                  "business": "receipt.txt"}
        for sample in (fields, json.dumps(fields), json.dumps(json.dumps(fields))):
            text = cg.bounded_evidence(sample, 900)
            self.assertNotIn(marker, text)
            self.assertIn("token_count", text)
            self.assertIn("receipt.txt", text)
        for sample in ("Cookie: item=sample; id=" + marker, "Set-Cookie: data=" + marker,
                       'session-token="' + "x" * 600 + marker, 'token=' + marker,
                       json.dumps(json.dumps({"token": marker}))):
            self.assertNotIn(marker, cg.redact_text(sample))
        cg.dispatch(self.h.event("PostToolUse", tool_name="mcp__fixture__read", tool_input={},
                                 tool_response=fields))
        state = self.h.state()
        self.assertNotIn(marker, json.dumps(state))
        state["evidence"][-1]["summary"] = "Cookie: id=one; other=" + marker
        handoff = cg.export_handoff(self.directory, state).read_text(encoding="utf-8")
        self.assertIn("mcp__fixture__read", handoff)
        self.assertNotIn(marker, handoff)
        self.assertNotIn(marker, cg.write_recovery(self.directory, state, "test"))
        self.assertNotIn(marker, cg.diagnose_context(state, session_dir=self.directory))

    def test_bulk_proof_index_rechecks_lost_references_on_next_read(self):
        state = self.h.state()
        item = state["requirements"][0]
        item["verification_contract"] = {
            "mode": "enforced", "obligations": [{"id": "read", "kind": "subject_readback"}]}
        state["evidence"] = [{"id": "E0001", "outcome": "success",
                              "core_origin_prompt_id": item["prompt_id"]}]
        state["proofs"] = [{"item_id": item["id"], "obligation_id": "read",
                            "evidence_ids": ["E0001"]}]
        self.assertNotIn(item["id"], cg.unresolved_proof_obligations(state))
        state["evidence"].clear()
        self.assertEqual(cg.unresolved_proof_obligations(state)[item["id"]], ["read"])
        self.assertEqual(cg.fulfilled_obligation_ids(state, item["id"]), set())

    def test_staged_checkpoint_pins_evidence_until_cleared(self):
        state = self.h.state()
        state["evidence"] = [{"id": f"E{i:04d}"} for i in range(1, 203)]
        state["completion_attempt"]["staged_control"] = cg.checkpoint_control(
            {"requirements": {"R001": {"evidence": ["E0001"]}}})
        cg.trim_evidence(state)
        ids = [row["id"] for row in state["evidence"]]
        self.assertIn("E0001", ids)
        self.assertNotIn("E0002", ids)
        self.assertEqual(len(ids), 201)
        state["completion_attempt"]["staged_control"] = None
        cg.trim_evidence(state)
        self.assertEqual(len(state["evidence"]), 200)

    def test_canonical_hook_reuses_only_the_original_payload(self):
        import cg_hook
        raw = b'{"hook_event_name":"PostToolUse"}'
        for bound in (raw, b"other"):
            stream = cg_hook._PreReadStdin(raw)
            stream._cg_decoded = (bound, json.loads(raw))
            with mock.patch.object(sys, "argv", ["guard", "hook"]), \
                    mock.patch.object(sys, "stdin", stream), \
                    mock.patch.object(cg, "dispatch", return_value={}) as dispatch, \
                    mock.patch.object(cg.json, "loads", wraps=json.loads) as decode:
                self.assertEqual(cg.main(), 0)
                self.assertEqual(decode.call_count, int(bound != raw))
                dispatch.assert_called_once()
