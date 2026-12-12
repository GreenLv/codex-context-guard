"""Adversarial negative controls for the coverage validator (schema v3).

Each test forges one manipulation the acceptance scope forbids — a swapped
case id, a fabricated successor, a fake locator file, a method owned by the
wrong class, a pass verdict over pending platform evidence, a tampered
title — and proves the validator rejects it. Count-only validation would
accept several of these forgeries.
"""

import copy
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "scripts"))
import check_incident_coverage as cic  # noqa: E402


def load_pair():
    index = json.loads((REPO_ROOT / "tests/fixtures/incidents/"
                        "library_case_index.json").read_text(encoding="utf-8"))
    coverage = json.loads(
        (REPO_ROOT / "tests/fixtures/incidents/"
         "historical_case_coverage.json").read_text(encoding="utf-8"))
    return index, coverage


def pending_windows_case(table):
    """Build a negative-control state independently of live acceptance status."""
    row = next(row for row in table["cases"]
               if row["id"] == "CGI-20260913-codex-archive-043")
    row.update(final_verdict="pending", windows_result="pending",
               missing_evidence=["synthetic missing Windows receipt"],
               owner="coordinator")
    row.pop("windows_evidence", None)
    return row


class IncompleteExceptionControls(unittest.TestCase):
    """A row citing incomplete-exception:<id> must match a reviewed entry
    with required fields; forged or pass-counting exceptions fail."""

    def setUp(self):
        self.index, self.base = load_pair()
        self.exceptions = json.loads(
            (REPO_ROOT / "tests/fixtures/incidents/incomplete_case_exceptions.json")
            .read_text(encoding="utf-8"))
        # Exercise the exception validator on a synthetic active version of
        # the retired case. The live coverage table stays retired and is
        # independently checked by the retirement forgery controls below.
        retired_id = "CGI-20260913-codex-archive-045"
        self.index["case_registry"]["records"][retired_id]["status"] = "active"
        next(row for row in self.base["cases"] if row["id"] == retired_id)["status"] = "active"

    def _rows(self):
        errors: list[str] = []
        cic.WINDOWS_NOT_REQUIRED_FROZEN = set(
            self.index.get("windows_not_required_case_ids") or [])
        try:
            verdicts = cic.validate_rows(self.base["cases"] + self.base["legacy"],
                                         REPO_ROOT, errors, self.exceptions)
        finally:
            cic.WINDOWS_NOT_REQUIRED_FROZEN = None
        return verdicts, errors

    def test_reviewed_exception_is_excluded_incomplete(self):
        # The pending bucket may carry real pending native-gate rows
        # (CG-0151); the synthetic mutation must stay reflected and
        # cleanly validated inside it.
        pending_windows_case(self.base)
        verdicts, errors = self._rows()
        self.assertEqual(errors, [])
        self.assertEqual(verdicts.get("excluded_incomplete"), 1)
        self.assertGreaterEqual(verdicts.get("pending"), 1)
        row = next(r for r in self.base["cases"]
                   if r["id"] == "CGI-20260913-codex-archive-045")
        self.assertEqual(row["final_verdict"], "excluded_incomplete")
        synthetic = next(r for r in self.base["cases"]
                         if r["id"] == "CGI-20260913-codex-archive-043")
        self.assertEqual(synthetic["final_verdict"], "pending")

    def test_unknown_exception_reference_rejected(self):
        # A prose marker on a row WITHOUT its own exception entry must
        # resolve to a reviewed entry or fail.
        row = next(r for r in self.base["cases"]
                   if r["id"] == "CGI-20260928-dsh-warm-resolver-scope-drift")
        row["missing_evidence"] = ["incomplete-exception:CGI-20990101-not-reviewed"]
        _, errors = self._rows()
        self.assertTrue(any("no reviewed entry" in e for e in errors), errors)

    def test_unapproved_exception_not_counted_closed(self):
        self.exceptions["exceptions"][0]["status"] = "draft"
        verdicts, _ = self._rows()
        # A non-approved entry keeps its row excluded_incomplete in name but
        # the entry cannot represent an accepted review; the release gate in
        # main() reads the approved status via check rows above.
        self.assertEqual(verdicts.get("excluded_incomplete"), 1)

    def test_exception_counting_as_pass_rejected(self):
        self.exceptions["exceptions"][0]["counts_as"] = "pass"
        row = next(r for r in self.base["cases"]
                   if r["id"] == "CGI-20260928-dsh-warm-resolver-scope-drift")
        row["missing_evidence"] = [
            "incomplete-exception:CGI-20260913-codex-archive-045"]
        _, errors = self._rows()
        self.assertTrue(any("must not count as a pass" in e for e in errors),
                        errors)


class ExceptionBypassControls(unittest.TestCase):
    """The R2 exception-mutation probe converted to invariant assertions:
    deleting the prose marker and flipping every cell/verdict to pass must
    fail validation, because the exact case-id association is independent
    of row prose."""

    def setUp(self):
        self.index, self.base = load_pair()
        self.exceptions = json.loads(
            (REPO_ROOT / "tests/fixtures/incidents/incomplete_case_exceptions.json")
            .read_text(encoding="utf-8"))
        # Exercise the exception validator on a synthetic active version of
        # the retired case. The live coverage table stays retired and is
        # independently checked by the retirement forgery controls below.
        retired_id = "CGI-20260913-codex-archive-045"
        self.index["case_registry"]["records"][retired_id]["status"] = "active"
        next(row for row in self.base["cases"] if row["id"] == retired_id)["status"] = "active"

    def _validate(self, index, coverage, exceptions):
        errors: list[str] = []
        cic.WINDOWS_NOT_REQUIRED_FROZEN = set(
            index.get("windows_not_required_case_ids") or [])
        try:
            cic.validate_rows(coverage["cases"] + coverage["legacy"],
                              REPO_ROOT, errors, exceptions)
        finally:
            cic.WINDOWS_NOT_REQUIRED_FROZEN = None
        return errors

    def test_pass_flip_with_retained_fixture_is_rejected(self):
        """Coordinator probe exception-mutation: 045 set all cells and the
        verdict to passed and removed the missing_evidence marker; the
        retained exception fixture must still force a rejection."""
        forged = copy.deepcopy(self.base)
        row = next(r for r in forged["cases"]
                   if r["id"] == "CGI-20260913-codex-archive-045")
        row["final_verdict"] = "executed_pass"
        row["source_result"] = "passed"
        row["macos_result"] = "passed"
        row["windows_result"] = "passed"
        row["missing_evidence"] = []
        errors = self._validate(self.index, forged, self.exceptions)
        self.assertTrue(
            any("must be excluded_incomplete" in e for e in errors), errors)

    def test_pass_flip_with_deleted_fixture_is_rejected(self):
        forged = copy.deepcopy(self.base)
        row = next(r for r in forged["cases"]
                   if r["id"] == "CGI-20260913-codex-archive-045")
        row["final_verdict"] = "executed_pass"
        row["source_result"] = "passed"
        row["macos_result"] = "passed"
        row["windows_result"] = "passed"
        row["missing_evidence"] = []
        errors = self._validate(self.index, forged, None)
        # The typed row field alone forces the rejection without any fixture.
        self.assertTrue(
            any("must be excluded_incomplete" in e for e in errors), errors)

    def test_orphan_exception_entry_rejected(self):
        exceptions = copy.deepcopy(self.exceptions)
        exceptions["exceptions"].append({
            "id": "CGI-20990101-codex-not-in-library",
            "kind": "incomplete_original_chain", "status": "approved",
            "missing": ["x"], "sources_checked": ["y"],
            "why_no_faithful_oracle": "z",
            "retained_generic_boundary": {"test_locator": "tests/test_context_guard.py"},
            "counts_as": "pending (never a pass)",
        })
        errors = []
        cic.check_exception_inventory(self.index, exceptions, errors)
        self.assertTrue(any("does not match any frozen case id" in e
                            for e in errors), errors)

    def test_duplicate_exception_entries_rejected(self):
        exceptions = copy.deepcopy(self.exceptions)
        exceptions["exceptions"].append(copy.deepcopy(exceptions["exceptions"][0]))
        errors = []
        cic.check_exception_inventory(self.index, exceptions, errors)
        self.assertTrue(any("must be" in e and "unique" in e for e in errors), errors)

    def test_unapproved_status_blocks_excluded_verdict(self):
        exceptions = copy.deepcopy(self.exceptions)
        exceptions["exceptions"][0]["status"] = "draft"
        errors = self._validate(self.index, self.base, exceptions)
        self.assertTrue(any("not approved" in e for e in errors), errors)


class RetiredCaseControls(unittest.TestCase):
    """A retirement cannot erase a different case or suppress the control."""

    def setUp(self):
        self.index, self.coverage = load_pair()
        self.rid = "CGI-20260913-codex-archive-045"
        self.row = next(row for row in self.coverage["cases"] if row["id"] == self.rid)
        self.record = self.index["case_registry"]["records"][self.rid]

    def test_exact_case_is_retired_and_others_keep_denominator(self):
        self.assertEqual(cic.validate_coverage(self.index, self.coverage), [])
        self.assertEqual(self.row["status"], "retired")
        self.assertEqual(self.record["status"], "retired")
        self.assertEqual(self.index["case_registry"]["active_case_count"], 58)
        self.assertEqual(self.index["legacy_source"]["active_case_count"], 8)
        errors = []
        with mock.patch.object(cic, "WINDOWS_NOT_REQUIRED_FROZEN",
                               set(self.index["windows_not_required_case_ids"])):
            verdicts = cic.validate_rows(self.coverage["cases"] + self.coverage["legacy"],
                                         REPO_ROOT, errors)
        self.assertEqual(sum(verdicts.values()), 66)
        self.assertNotIn("excluded_incomplete", verdicts)
        self.assertEqual(errors, [])

    def test_changed_original_digest_is_rejected_even_if_both_tables_change(self):
        self.record["record_sha256"] = "f" * 64
        self.record["retirement"]["sha256"] = "f" * 64
        self.row["retirement"]["sha256"] = "f" * 64
        self.assertTrue(any("reviewed" in e for e in cic.validate_coverage(self.index, self.coverage)))

    def test_reactivating_retired_case_is_rejected(self):
        self.record["status"] = self.row["status"] = "active"
        self.index["case_registry"]["active_case_count"] += 1
        self.coverage["denominator"]["case_registry"]["active"] += 1
        self.assertTrue(any("retired" in e for e in cic.validate_coverage(self.index, self.coverage)))

    def test_a_different_retirement_is_rejected(self):
        case = next(row for row in self.coverage["cases"] if row["status"] == "active")
        self.index["case_registry"]["records"][case["id"]]["status"] = case["status"] = "retired"
        self.index["case_registry"]["active_case_count"] -= 1
        self.coverage["denominator"]["case_registry"]["active"] -= 1
        self.assertTrue(any("retired case inventory" in e for e in cic.validate_coverage(self.index, self.coverage)))

    def test_retained_generic_control_runs_and_is_not_a_case(self):
        rows = self.coverage["cases"] + self.coverage["legacy"]
        controls = cic.retired_control_rows(rows)
        self.assertEqual(len(controls), 1)
        self.assertNotEqual(controls[0]["id"], self.rid)
        errors = []
        receipts = cic.execute_receipts(REPO_ROOT, controls, errors)
        self.assertEqual(errors, [])
        receipt = receipts[controls[0]["id"]]
        self.assertTrue(receipt["executed"])
        self.assertEqual(set(receipt["outcomes"].values()), {"passed"})

    def test_release_consumer_requires_retained_control_receipt(self):
        controls = cic.retired_control_rows(self.coverage["cases"] + self.coverage["legacy"])
        report = {"valid": True, "errors": [],
                  "candidate_binding": {"prepared_source_sha256": "a" * 64},
                  "release_gate": {"closes_release_gate": True, "blocking_rows": []},
                  "execution_receipts": {"active-example": {
                      "executed": True, "nodeids": ["tests/test_x.py::t"],
                      "outcomes": {"tests/test_x.py::t": "passed"}}}}
        failures = cic.release_gate_failures(report, ["active-example", controls[0]["id"]])
        self.assertTrue(any(controls[0]["id"] in failure for failure in failures), failures)
        report["execution_receipts"][controls[0]["id"]] = {
            "executed": True, "nodeids": ["tests/test_control.py::t"],
            "outcomes": {"tests/test_control.py::t": "skipped"}}
        failures = cic.release_gate_failures(report, ["active-example", controls[0]["id"]])
        self.assertTrue(any("skipped" in failure and controls[0]["id"] in failure
                            for failure in failures), failures)

    def test_source_bytes_must_match_manifest_and_original(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            case = root / "source.json"
            case.write_bytes(b"synthetic retained case")
            pin = {"case_id": "synthetic", "path": "source.json",
                   "sha256": hashlib.sha256(case.read_bytes()).hexdigest(),
                   "introduced_commit": "a" * 40, "manifest_path": "retired.json"}
            manifest = {"schema": "cgeval-retired-cases/v1",
                        "entries": [{key: pin[key] for key in
                                     ("case_id", "path", "sha256", "introduced_commit")}]}
            manifest_path = root / "retired.json"
            manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
            pin["manifest_sha256"] = hashlib.sha256(manifest_path.read_bytes()).hexdigest()
            with mock.patch.object(cic, "RETIRED_CASE_PINS", {"synthetic": pin}):
                self.assertEqual(cic.validate_retirement_sources(root), [])
                case.write_bytes(b"changed")
                self.assertTrue(cic.validate_retirement_sources(root))
                case.write_bytes(b"synthetic retained case")
                manifest_path.write_text("{}", encoding="utf-8")
                self.assertTrue(cic.validate_retirement_sources(root))

    def test_changed_or_missing_control_pin_is_rejected(self):
        self.record["retirement"]["control_locator"] = "tests/test_context_guard.py"
        self.row["retirement"]["control_locator"] = "tests/test_context_guard.py"
        self.assertTrue(any("reviewed" in e for e in cic.validate_coverage(self.index, self.coverage)))


class CoverageForgeryTests(unittest.TestCase):
    def setUp(self):
        self.index, self.base = load_pair()

    def forge(self):
        return copy.deepcopy(self.base)

    def test_baseline_table_is_valid(self):
        self.assertEqual(cic.validate_coverage(self.index, self.base), [])
        errors: list[str] = []
        cic.WINDOWS_NOT_REQUIRED_FROZEN = set(
            self.index.get("windows_not_required_case_ids") or [])
        try:
            verdicts = cic.validate_rows(
                self.base["cases"] + self.base["legacy"], REPO_ROOT, errors,
                json.loads((REPO_ROOT
                            / "tests/fixtures/incidents/incomplete_case_exceptions.json")
                           .read_text(encoding="utf-8")))
        finally:
            cic.WINDOWS_NOT_REQUIRED_FROZEN = None
        self.assertEqual(errors, [])
        expected = (self.index["case_registry"]["active_case_count"]
                    + self.index["legacy_source"]["active_case_count"])
        self.assertEqual(sum(verdicts.values()), expected)

    def test_swapped_case_id_rejected(self):
        forged = self.forge()
        forged["cases"][0]["id"] = "CGI-20990101-codex-not-in-library"
        errors = cic.validate_coverage(self.index, forged)
        self.assertTrue(any("id set differs" in error for error in errors),
                        errors)

    def test_tampered_title_rejected(self):
        forged = self.forge()
        forged["cases"][0]["title"] = "Unrelated forged summary"
        errors = cic.validate_coverage(self.index, forged)
        self.assertTrue(any("title differs" in error for error in errors),
                        errors)

    def test_fabricated_successor_rejected(self):
        forged = self.forge()
        for row in forged["cases"]:
            if row["status"] == "superseded":
                row["successor"] = "CGI-20260913-codex-archive-009"
                break
        errors = cic.validate_coverage(self.index, forged)
        self.assertTrue(any("not the library's real successor" in error
                            for error in errors), errors)

    def test_active_row_claiming_successor_rejected(self):
        forged = self.forge()
        for row in forged["cases"]:
            if row["status"] == "active":
                row["successor"] = "CGI-20260913-codex-archive-022"
                break
        errors = cic.validate_coverage(self.index, forged)
        self.assertTrue(any("must not claim a successor" in error
                            for error in errors), errors)

    def test_fake_locator_file_rejected(self):
        errors: list[str] = []
        cic.resolve_locator(REPO_ROOT,
                            "tests/does_not_exist.py::NoSuchClass::test_not_real",
                            errors)
        self.assertTrue(any("file missing" in error for error in errors))

    def test_wrong_class_method_ownership_rejected(self):
        errors: list[str] = []
        # The method exists, but on a different class than claimed.
        cic.resolve_locator(
            REPO_ROOT,
            "tests/test_incident_library_regression.py::SilentAllowCases::"
            "test_cgi_2026_009_017_026_default_path_allows_ordinary_business",
            errors)
        self.assertTrue(any("not owned by class" in error for error in errors))

    def test_pass_over_pending_platform_evidence_rejected(self):
        forged = self.forge()
        row = pending_windows_case(forged)
        row["final_verdict"] = "executed_pass"
        errors: list[str] = []
        cic.validate_rows(forged["cases"], REPO_ROOT, errors)
        self.assertTrue(
            any("executed_pass requires windows passed or not_required" in e
                or "cannot coexist" in e for e in errors), errors)

    def test_pending_without_missing_evidence_rejected(self):
        forged = self.forge()
        row = pending_windows_case(forged)
        row["missing_evidence"] = []
        errors: list[str] = []
        cic.validate_rows(forged["cases"], REPO_ROOT, errors)
        self.assertTrue(any("pending without missing_evidence" in error
                            for error in errors), errors)

    def test_not_applicable_shortcut_rejected(self):
        forged = self.forge()
        for row in forged["cases"]:
            if row["status"] == "active":
                row["final_verdict"] = "not_applicable"
                break
        errors: list[str] = []
        cic.validate_rows(forged["cases"], REPO_ROOT, errors)
        self.assertTrue(any("not_applicable requires" in error
                            for error in errors), errors)


class PlatformEnumAndExecutionControls(unittest.TestCase):
    """Review round-2 counterexamples: platform failures promoted to pass,
    and a required second locator whose failure the runner never saw."""

    @classmethod
    def setUpClass(cls):
        cls.index, cls.table = load_pair()

    def forge(self):
        import copy
        return copy.deepcopy(self.table)

    def test_failed_platform_cannot_be_executed_pass(self):
        for field in ("windows_result", "macos_result"):
            with self.subTest(field=field):
                forged = self.forge()
                row = pending_windows_case(forged)
                row.update(windows_result="failed" if field == "windows_result"
                           else row.get("windows_result"),
                           macos_result="failed" if field == "macos_result"
                           else row.get("macos_result"),
                           final_verdict="executed_pass",
                           source_result="passed", missing_evidence=[])
                errors = []
                cic.validate_rows(forged["cases"], REPO_ROOT, errors)
                self.assertTrue(
                    any("cannot coexist" in e for e in errors), errors)

    def test_out_of_vocabulary_result_rejected(self):
        forged = self.forge()
        row = next(r for r in forged["cases"] if r["status"] == "active")
        row["source_result"] = "unknown"
        errors = []
        cic.validate_rows(forged["cases"], REPO_ROOT, errors)
        self.assertTrue(any("outside the closed vocabulary" in e
                            for e in errors), errors)

    def test_pending_requires_an_unpassed_platform(self):
        forged = self.forge()
        row = pending_windows_case(forged)
        row["windows_result"] = "passed"
        errors = []
        cic.validate_rows(forged["cases"], REPO_ROOT, errors)
        self.assertTrue(any("needs at least one unpassed platform" in e
                            for e in errors), errors)

    def test_every_required_locator_executes_and_fails_loudly(self):
        import tempfile

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "tests").mkdir()
            (root / "tests/test_two.py").write_text(
                "import unittest\n"
                "class TestProbe(unittest.TestCase):\n"
                " def test_pass(self): self.assertTrue(True)\n"
                " def test_fail(self): self.fail('required test fails')\n")
            row = dict(id="probe", status="active",
                       test_locator="tests/test_two.py::TestProbe::test_pass "
                                    "and ::test_fail")
            errors: list[str] = []
            receipts = cic.execute_receipts(root, [row], errors)
            receipt = receipts["probe"]
            self.assertEqual(len(receipt["nodeids"]), 2)
            self.assertIn("tests/test_two.py::TestProbe::test_fail",
                          receipt["results"])
            self.assertEqual(receipt["results"][
                "tests/test_two.py::TestProbe::test_fail"], 1)
            self.assertTrue(any("required nodeid not passed" in e
                                for e in errors), errors)

    def test_nodeid_expansion_inherits_file_and_class(self):
        nodeids = cic.locator_nodeids(
            "tests/a.py::A::m1 and ::m2; tests/b.py::B::m3")
        self.assertEqual(nodeids, ["tests/a.py::A::m1", "tests/a.py::A::m2",
                                   "tests/b.py::B::m3"])

    def test_empty_nodeid_collection_rejected(self):
        row = dict(id="empty", status="active", test_locator="notes.md only")
        errors: list[str] = []
        receipts = cic.execute_receipts(REPO_ROOT, [row], errors)
        self.assertFalse(receipts["empty"]["executed"])
        self.assertTrue(any("no executable in-repo nodeid" in e
                            for e in errors))

    def test_receipts_bind_test_file_bytes(self):
        """Receipt digests must match current file bytes (stale guard)."""
        import hashlib
        import tempfile

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "tests").mkdir()
            (root / "tests/test_bind.py").write_text(
                "import unittest\nclass B(unittest.TestCase):\n"
                " def test_ok(self): self.assertTrue(True)\n")
            row = dict(id="bind", status="active",
                       test_locator="tests/test_bind.py::B::test_ok")
            errors: list[str] = []
            receipts = cic.execute_receipts(root, [row], errors)
            digest = receipts["bind"]["file_digests"][
                "tests/test_bind.py::B::test_ok"]
            self.assertEqual(
                digest,
                hashlib.sha256((root / "tests/test_bind.py").read_bytes())
                .hexdigest())
            # Mutating the file afterwards makes the receipt stale.
            (root / "tests/test_bind.py").write_text(
                "import unittest\nclass B(unittest.TestCase):\n"
                " def test_ok(self): self.assertTrue(True)\n# changed\n")
            current = hashlib.sha256(
                (root / "tests/test_bind.py").read_bytes()).hexdigest()
            self.assertNotEqual(digest, current)


class RequiredNodeOutcomeControls(unittest.TestCase):
    """A required nodeid must actually PASS: skip/xfail/zero-collection are
    not executed assertions even when pytest exits 0."""

    def run_receipt(self, source, method="test_native"):
        import tempfile

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "tests").mkdir()
            (root / "tests/test_outcome.py").write_text(source)
            row = dict(id="probe", status="active",
                       test_locator=f"tests/test_outcome.py::TestProbe::{method}")
            errors: list[str] = []
            receipts = cic.execute_receipts(root, [row], errors)
            key = f"tests/test_outcome.py::TestProbe::{method}"
            return (receipts["probe"]["outcomes"][key], errors)

    def test_teardown_error_rejected(self):
        """Review r4 counterexample: pass surface + nonzero exit must fail."""
        outcome, errors = self.run_receipt(
            "class TestProbe:\n"
            " def test_native(self): pass\n"
            " def teardown_method(self): raise RuntimeError('cleanup failed')\n")
        self.assertIn(outcome, ("error", "failed"))
        self.assertTrue(any("not passed" in e for e in errors), errors)

    def test_setup_error_rejected(self):
        outcome, errors = self.run_receipt(
            "import pytest\n"
            "@pytest.fixture\n"
            "def boom():\n"
            " raise RuntimeError('setup')\n"
            "class TestProbe:\n"
            " def test_native(self, boom): pass\n")
        self.assertIn(outcome, ("error", "failed"))
        self.assertTrue(any("not passed" in e for e in errors))

    def test_call_failure_rejected(self):
        outcome, errors = self.run_receipt(
            "class TestProbe:\n"
            " def test_native(self): self.fail('call failed')\n")
        self.assertEqual(outcome, "failed")
        self.assertTrue(any("not passed (failed)" in e for e in errors))

    def test_xpass_rejected(self):
        outcome, errors = self.run_receipt(
            "import unittest\nclass TestProbe(unittest.TestCase):\n"
            " @unittest.expectedFailure\n"
            " def test_native(self): self.assertTrue(True)\n")
        self.assertIn(outcome, ("xpassed", "failed"))
        self.assertTrue(any("not passed" in e for e in errors), errors)

    def test_passing_required_nodeid_accepted(self):
        outcome, errors = self.run_receipt(
            "import unittest\nclass TestProbe(unittest.TestCase):\n"
            " def test_native(self): self.assertTrue(True)\n")
        self.assertEqual(outcome, "passed")
        self.assertEqual(errors, [])


class FrozenWaiverControls(unittest.TestCase):
    def setUp(self):
        self.index, self.table = load_pair()

    def test_frozen_windows_only_cases_accept_actual_windows_pass(self):
        # Independent oracle: the three exact entries in the frozen canonical
        # closure's windows_tool_successors, not the validator's own allowlist.
        for name in ("helper-path", "readonly-acl", "snapshot-bytes"):
            rid = f"CGI-20261005-codex-{name}-0151-windows-verified"
            with self.subTest(case=rid):
                errors = []
                cic._check_result_alignment(rid, {
                    "source_result": "passed", "macos_result": "not_required",
                    "windows_result": "passed", "final_verdict": "executed_pass",
                }, errors)
                self.assertEqual(errors, [])

    def test_windows_only_waiver_never_waives_windows_evidence(self):
        rid = "CGI-20261005-codex-readonly-acl-0151-windows-verified"
        for result in (None, "unknown", "failed", "not_run", "pending",
                       "environment_unavailable", "not_required"):
            with self.subTest(result=result):
                errors = []
                cic._check_result_alignment(rid, {
                    "source_result": "passed", "macos_result": "not_required",
                    "windows_result": result, "final_verdict": "executed_pass",
                }, errors)
                self.assertTrue(errors)

    def test_unreviewed_macos_waivers_are_rejected(self):
        for rid in ("unknown", "CGI-20261005-codex-collector-signed-request-restoration-drift",
                    "CGI-20261002-codex-pause-resume-wait-stall-0151-macos-verified"):
            with self.subTest(case=rid):
                errors = []
                cic._check_result_alignment(rid, {
                    "source_result": "passed", "macos_result": "not_required",
                    "windows_result": "passed", "final_verdict": "executed_pass",
                    "macos_not_required": True,
                }, errors)
                self.assertTrue(any("frozen applicability waiver" in e for e in errors))

    def test_frozen_case_still_requires_known_macos_and_source_results(self):
        rid = "CGI-20261005-codex-helper-path-0151-windows-verified"
        for field, result in (("macos_result", None), ("macos_result", "unknown"),
                              ("source_result", None), ("source_result", "not_required")):
            with self.subTest(field=field, result=result):
                row = {"source_result": "passed", "macos_result": "not_required",
                       "windows_result": "passed", "final_verdict": "executed_pass"}
                row[field] = result
                errors = []
                cic._check_result_alignment(rid, row, errors)
                self.assertTrue(errors)

    def test_required_windows_cannot_self_waive(self):
        import copy

        forged = copy.deepcopy(self.table)
        row = pending_windows_case(forged)
        row.update(windows_result="not_required", source_result="passed",
                   macos_result="passed", final_verdict="executed_pass",
                   missing_evidence=[])
        errors: list[str] = []
        cic.WINDOWS_NOT_REQUIRED_FROZEN = set(
            self.index.get("windows_not_required_case_ids") or [])
        try:
            cic.validate_rows(forged["cases"], REPO_ROOT, errors)
        finally:
            cic.WINDOWS_NOT_REQUIRED_FROZEN = None
        self.assertTrue(any("frozen applicability waiver" in e
                            for e in errors), errors)

    def test_legitimate_not_required_still_accepted(self):
        errors: list[str] = []
        cic.WINDOWS_NOT_REQUIRED_FROZEN = set(
            self.index.get("windows_not_required_case_ids") or [])
        try:
            verdicts = cic.validate_rows(
                self.table["cases"] + self.table["legacy"], REPO_ROOT, errors,
                json.loads((REPO_ROOT
                            / "tests/fixtures/incidents/incomplete_case_exceptions.json")
                           .read_text(encoding="utf-8")))
        finally:
            cic.WINDOWS_NOT_REQUIRED_FROZEN = None
        self.assertEqual(errors, [])
        expected = (self.index["case_registry"]["active_case_count"]
                    + self.index["legacy_source"]["active_case_count"])
        self.assertEqual(sum(verdicts.values()), expected)


class DefaultCliAndIdentityControls(unittest.TestCase):
    def test_default_cli_runs_without_execute(self):
        import subprocess

        completed = subprocess.run(
            [sys.executable, "scripts/check_incident_coverage.py", "."],
            capture_output=True, text=True, cwd=str(REPO_ROOT), timeout=300)
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertNotIn("Traceback", completed.stderr)
        self.assertIn('"valid": true', completed.stdout)

    def test_canonical_identity_matches_handoff_encoding(self):
        """The checker delegates to the ONE v2 implementation; this control
        recomputes the canonical encoding independently (HEAD-bound, NUL
        status with untracked-files=all, explicit bindings) and requires
        byte equality with both the checker and the CLI tool."""
        import hashlib

        head = subprocess.run(["git", "rev-parse", "HEAD"], cwd=REPO_ROOT,
                              capture_output=True, text=True).stdout.strip()
        raw = subprocess.run(
            ["git", "status", "--porcelain=v1", "-z",
             "--untracked-files=all"], cwd=REPO_ROOT, capture_output=True
        ).stdout
        entries = [item for item in raw.split(b"\0") if item]
        digest = hashlib.sha256()
        digest.update(b"prepared-source/v2\0")
        digest.update(head.encode())
        digest.update(b"\0")
        index = 0
        while index < len(entries):
            entry = entries[index]
            xy = entry[:2].decode()
            path = entry[3:].decode("utf-8", "surrogateescape")
            index += 1
            if "R" in xy or "C" in xy:
                index += 1  # origin path handled by the canonical impl
            target = REPO_ROOT / path
            digest.update(path.encode())
            digest.update(b"\0")
            digest.update(hashlib.sha256(target.read_bytes()).digest()
                          if target.is_file() else b"deleted")
            digest.update(b"\0")
        identity = cic.prepared_source_identity(REPO_ROOT)
        self.assertEqual(identity["head"], head)
        self.assertEqual(identity["prepared_source_sha256"],
                         digest.hexdigest())
        import importlib.util

        spec = importlib.util.spec_from_file_location(
            "ai", REPO_ROOT / "tools/validation/acceptance_identity.py")
        ai = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(ai)
        self.assertEqual(ai.prepared_source_identity(REPO_ROOT)
                         ["prepared_source_sha256"],
                         identity["prepared_source_sha256"])


class ReleaseGateConsumerControls(unittest.TestCase):
    """rc 0 is not a release pass: the consumer must fail each closure gap.

    Forged reports are used; the underlying data is never edited to make a
    pending row pass.
    """

    def active_ids(self):
        index, coverage = load_pair()
        rows = coverage["cases"] + coverage["legacy"]
        return [row["id"] for row in rows
                if row.get("status") not in cic.INACTIVE_STATUSES]

    def base_report(self):
        return {"valid": True, "errors": [],
                "candidate_binding": {"prepared_source_sha256": "a" * 64},
                "release_gate": {"closes_release_gate": True,
                                 "blocking_rows": []},
                "execution_receipts": {}}

    def test_clean_report_with_complete_passing_receipts_releases(self):
        receipts = {rid: {"executed": True,
                          "nodeids": ["tests/test_x.py::t"],
                          "outcomes": {"tests/test_x.py::t": "passed"}}
                    for rid in self.active_ids()}
        report = self.base_report()
        report["execution_receipts"] = receipts
        self.assertEqual(cic.release_gate_failures(report, self.active_ids()), [])

    def test_pending_blocking_row_keeps_gate_closed(self):
        report = self.base_report()
        report["release_gate"] = {"closes_release_gate": False,
                                  "blocking_rows": ["CGI-1"]}
        failures = cic.release_gate_failures(report, self.active_ids())
        self.assertTrue(any("closes_release_gate is not true" in f
                            and "CGI-1" in f for f in failures), failures)
        self.assertTrue(any("no execution receipts" in f for f in failures))

    def test_valid_report_without_receipts_is_rejected(self):
        report = self.base_report()
        report["execution_receipts"] = None
        failures = cic.release_gate_failures(report, self.active_ids())
        self.assertIn("no execution receipts (run with --execute)", failures)

    def test_missing_row_receipt_and_skipped_node_are_rejected(self):
        receipts = {rid: {"executed": True,
                          "nodeids": ["tests/test_x.py::t"],
                          "outcomes": {"tests/test_x.py::t": "passed"}}
                    for rid in self.active_ids()}
        del receipts[self.active_ids()[0]]
        receipts[self.active_ids()[1]] = {
            "executed": True, "nodeids": ["tests/test_x.py::t"],
            "outcomes": {"tests/test_x.py::t": "skipped"}}
        report = self.base_report()
        report["execution_receipts"] = receipts
        failures = cic.release_gate_failures(report, self.active_ids())
        self.assertTrue(any(f"no receipt for active rows: {self.active_ids()[0]}"
                            in f for f in failures), failures)
        self.assertTrue(any(self.active_ids()[1] in f
                            and "skipped" in f for f in failures), failures)

    def test_partial_outcome_inventory_and_invalid_report_are_rejected(self):
        receipts = {self.active_ids()[0]: {"executed": True,
                                           "nodeids": ["tests/test_x.py::a",
                                                       "tests/test_x.py::b"],
                                           "outcomes": {
                                               "tests/test_x.py::a": "passed"}}}
        report = self.base_report()
        report["valid"] = False
        report["errors"] = ["forged digest"]
        report["execution_receipts"] = receipts
        failures = cic.release_gate_failures(report, self.active_ids())
        self.assertIn("validation report is not valid", failures)
        self.assertTrue(any("incomplete execution receipt" in f
                            for f in failures), failures)

    def test_cli_release_gate_exit_3_without_execute(self):
        with tempfile.TemporaryDirectory() as temporary:
            coverage_path = Path(temporary) / "coverage.json"
            report_path = Path(temporary) / "coverage-report.json"
            _, coverage = load_pair()
            pending_windows_case(coverage)
            coverage_path.write_text(json.dumps(coverage), encoding="utf-8")
            completed = subprocess.run(
                [sys.executable, "scripts/check_incident_coverage.py", ".",
                 "--coverage", str(coverage_path), "--release-gate",
                 "--report", str(report_path)], capture_output=True, text=True,
                encoding="utf-8", env={**os.environ, "PYTHONIOENCODING": "utf-8"},
                cwd=str(REPO_ROOT), timeout=300)
            self.assertEqual(completed.returncode, 3, completed.stderr)
            self.assertIn("no execution receipts", completed.stderr)
            self.assertIn("closes_release_gate is not true", completed.stderr)
            report = json.loads(report_path.read_text(encoding="utf-8"))
            self.assertTrue(report["valid"], report["errors"])
            self.assertIsNone(report["execution_receipts"])
            consumer = report["release_gate"]["consumer"]
            self.assertEqual(consumer["mode"], "release")
            self.assertIs(consumer["passed"], False)
            self.assertIn("no execution receipts (run with --execute)",
                          consumer["failures"])
            self.assertTrue(any("closes_release_gate is not true" in item
                                for item in consumer["failures"]))


class RejectedIntakeControls(unittest.TestCase):
    """R2 RF-HISTORY: rejected library intakes stay pinned outside the
    denominator; a forged or re-admitted rejected id is refused."""

    def setUp(self):
        self.index, self.coverage = load_pair()

    def errors(self):
        return cic.validate_coverage(self.index, self.coverage)

    def test_frozen_pair_pins_the_rejected_plan_only_intake(self):
        self.assertEqual(self.errors(), [])
        rejected = {entry["path"]: entry for entry in self.index["rejected_intakes"]}
        original = rejected["benchmarks/incidents/cases/"
                            "CGI-20261106-codex-plan-only-edit-obligation-source-fixed.json"]
        self.assertEqual(original["sha256"],
                         "9609532b06622bf0d16ae0da64b65aa5231bd7cadafd77e1219d3afe1a273f27")
        self.assertIn(original["successor"], self.index["case_registry"]["records"])
        self.assertNotIn(original["case_id"], self.index["case_registry"]["records"])

    def test_readmitted_rejected_id_is_refused(self):
        entry = self.index["rejected_intakes"][0]
        self.index["case_registry"]["records"][entry["case_id"]] = dict(
            self.index["case_registry"]["records"][entry["successor"]])
        self.assertTrue(any("cannot be a case" in e for e in self.errors()))

    def test_missing_successor_and_forged_fields_are_refused(self):
        for mutation in ({"successor": "CGI-20260101-codex-absent"},
                         {"sha256": "abc"}, {"kind": "exempt"}):
            with self.subTest(mutation=mutation):
                index = copy.deepcopy(self.index)
                index["rejected_intakes"][0].update(mutation)
                self.assertTrue(cic.validate_coverage(index, self.coverage))
        index = copy.deepcopy(self.index)
        index["rejected_intakes"][0]["note"] = "extra"
        self.assertTrue(cic.validate_coverage(index, self.coverage))
        index = copy.deepcopy(self.index)
        index["rejected_intakes"].append(dict(index["rejected_intakes"][0]))
        self.assertTrue(any("duplicate" in e for e in cic.validate_coverage(index, self.coverage)))
