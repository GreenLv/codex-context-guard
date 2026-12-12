#!/usr/bin/env python3
"""Validate the historical incident per-case coverage table (schema v3).

The frozen index pins every library record's identity (id, title, family,
runtime, status, successor lineage, record digest). Validation is record by
record: a forged id, a swapped title, a fabricated successor or a mismatched
lineage fails even when counts match. Test locators must resolve to a real
file, a real class and a method that actually belongs to that class. With
``--execute``, EVERY required nodeid of every active row runs through pytest
(deduplicated across rows, never only the first) and each must pass.

Exit code 0 means only that the data and any executed nodes are valid; the
report's ``release_gate.closes_release_gate`` can still be false. A release
consumer passes ``--release-gate`` (with ``--execute``): it exits 3 unless the
gate closes, the receipt inventory covers every active row, and every
required node passed. See ``release_gate_failures``.

Import ``validate_coverage`` for adversarial self-checks (see
tests/test_incident_coverage_negative_controls.py).
"""

from __future__ import annotations

import argparse
import ast
import hashlib
import json
import re
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

VERDICTS = {"executed_pass", "executed_fail", "not_applicable", "analogue_only",
            "pending", "excluded_incomplete"}
PASSING = {"executed_pass"}
# Closed platform/source result vocabulary and the applicability rules that
# bind it to verdicts. Anything else is rejected; no failed/not_run/unknown
# platform cell can coexist with executed_pass.
PLATFORM_RESULTS = {"passed", "failed", "not_run", "pending",
                    "environment_unavailable", "not_required"}
SOURCE_RESULTS = {"passed", "failed", "not_run", "pending",
                  "environment_unavailable"}

# One reviewed retirement, bound to its retained source and canonical manifest.
# Its generic control remains mandatory but is not a historical case receipt.
RETIRED_CASE_PINS = {
    "CGI-20260913-codex-archive-045": {
        "case_id": "CGI-20260913-codex-archive-045",
        "path": "benchmarks/incidents/cases/CGI-20260913-codex-archive-045.json",
        "sha256": "a98ba40a12b171084fff356bc16e56426198c0469fae4feb97ec8fbeca2fbc71",
        "introduced_commit": "e4e0ce111d7613ee78ca092467f45fa02d6031a6",
        "manifest_path": "benchmarks/incidents/retired-cases.json",
        "manifest_sha256": "14b8dc384e17af98113e8b02db7d872842c66664fb0a583e29e32232ab5a6a0b",
        "control_locator": "tests/test_incident_library_regression.py::WindowsPlatformSourceCases::test_cgi_2026_045_diagnose_bounded_and_controls_rejected",
    },
}
INACTIVE_STATUSES = {"superseded", "legacy-superseded", "retired"}


def retired_control_rows(rows: list) -> list[dict]:
    retired = {row.get("id") for row in rows if row.get("status") == "retired"}
    return [{"id": "retired-control:" + rid, "status": "control",
             "test_locator": pin["control_locator"]}
            for rid, pin in sorted(RETIRED_CASE_PINS.items()) if rid in retired]
# Windows applicability is FROZEN from the library contract: only these case
# ids are legitimately Windows-not-required. A pending-Windows row can never
# waive itself into not_required; edits here require independent review.
WINDOWS_NOT_REQUIRED_FROZEN: set[str] | None = None  # loaded from index
# Frozen applicability, not a result inferred from the submitted coverage row.
# Authority: the canonical library at 4ed85ea11ff8ccd307e3c59be885161a265892c4,
# docs/acceptance/context-guard-0.15.1-case-closure-2026-10-05.json,
# SHA-256 6720d4560482e1204559d5c1aafedad0701c8c5a5340a6f982ef527748201ab8,
# windows_tool_successors[].native_macos. These three reviewed Windows-only
# cases explicitly say not_required. Windows origin alone grants no waiver;
# in particular the collector repair has no such applicability declaration.
MACOS_NOT_REQUIRED_FROZEN = frozenset({
    "CGI-20261005-codex-helper-path-0151-windows-verified",
    "CGI-20261005-codex-readonly-acl-0151-windows-verified",
    "CGI-20261005-codex-snapshot-bytes-0151-windows-verified",
})


def validate_retirement_sources(library_root: Path) -> list[str]:
    """Compare pinned retirement manifest and retained record to library bytes."""
    errors: list[str] = []
    manifests: dict[str, dict] = {}
    for rid, pin in RETIRED_CASE_PINS.items():
        try:
            manifest_path = library_root / pin["manifest_path"]
            manifest_bytes = manifest_path.read_bytes()
            if hashlib.sha256(manifest_bytes).hexdigest() != pin["manifest_sha256"]:
                raise ValueError("retirement manifest hash differs")
            if pin["manifest_path"] not in manifests:
                manifests[pin["manifest_path"]] = json.loads(manifest_bytes.decode("utf-8"))
            manifest = manifests[pin["manifest_path"]]
            entries = manifest.get("entries") if isinstance(manifest, dict) else None
            if (manifest.get("schema") != "cgeval-retired-cases/v1"
                    or not isinstance(entries, list)):
                raise ValueError("retirement manifest schema differs")
            matching = [row for row in entries if isinstance(row, dict) and row.get("case_id") == rid]
            if len(matching) != 1 or any(matching[0].get(key) != pin[key]
                                         for key in ("case_id", "path", "sha256", "introduced_commit")):
                raise ValueError("retirement manifest entry differs")
            if hashlib.sha256((library_root / pin["path"]).read_bytes()).hexdigest() != pin["sha256"]:
                raise ValueError("retired source record hash differs")
        except (OSError, UnicodeError, ValueError, TypeError, AttributeError) as exc:
            errors.append(f"{rid}: retirement source verification failed: {type(exc).__name__}: {exc}")
    return errors


def _windows_required(rid: str) -> bool:
    waived = WINDOWS_NOT_REQUIRED_FROZEN
    return not (waived is not None and rid in waived)


def _check_result_alignment(rid, row, errors):
    for field, allowed in (("source_result", SOURCE_RESULTS),
                           ("macos_result", PLATFORM_RESULTS),
                           ("windows_result", PLATFORM_RESULTS)):
        if row.get(field) not in allowed:
            errors.append(f"{rid}: {field}={row.get(field)!r} outside the "
                          f"closed vocabulary {sorted(allowed)}")
    verdict = row.get("final_verdict")
    not_passed = [f for f in ("source_result", "macos_result", "windows_result")
                  if row.get(f) in {"failed", "not_run", "unknown",
                                    "environment_unavailable"}]
    if verdict == "executed_pass" and not_passed:
        errors.append(
            f"{rid}: executed_pass cannot coexist with {not_passed}")
    if verdict == "executed_pass":
        if row.get("source_result") != "passed":
            errors.append(f"{rid}: executed_pass requires source passed")
        if row.get("macos_result") != "passed":
            if (row.get("macos_result") != "not_required"
                    or rid not in MACOS_NOT_REQUIRED_FROZEN):
                errors.append(
                    f"{rid}: executed_pass requires macos passed or a frozen "
                    "applicability waiver; the row cannot waive itself")
            elif row.get("windows_result") != "passed":
                errors.append(
                    f"{rid}: frozen macos not_required requires windows passed")
        if row.get("windows_result") not in {"passed", "not_required"}:
            errors.append(
                f"{rid}: executed_pass requires windows passed or not_required")
        if (row.get("windows_result") == "not_required"
                and _windows_required(rid)):
            errors.append(
                f"{rid}: windows not_required is not in the frozen "
                "applicability waiver; the row cannot waive itself")
    if verdict == "analogue_only" and row.get("source_result") != "passed":
        errors.append(f"{rid}: analogue_only still requires source passed")
    if verdict == "pending":
        if not any(row.get(f) in {"failed", "not_run", "pending",
                                   "environment_unavailable"}
                   for f in ("source_result", "macos_result", "windows_result")):
            errors.append(
                f"{rid}: pending verdict needs at least one unpassed platform")
REQUIRED_ACTIVE_FIELDS = (
    "current_contract", "trigger", "positive", "negative", "test_locator",
    "source_result", "macos_result", "windows_result", "final_verdict",
    "owner", "missing_evidence",
)


def class_method_index(root: Path, file_path: Path):
    """Map class name -> set of method names for one test file."""
    tree = ast.parse(file_path.read_text(encoding="utf-8"))
    classes: dict[str, set[str]] = {}
    for node in tree.body:
        if isinstance(node, ast.ClassDef):
            methods = {child.name for child in node.body
                       if isinstance(child, (ast.FunctionDef,
                                             ast.AsyncFunctionDef))}
            classes[node.name] = methods
    return classes


def resolve_locator(root: Path, locator: str, errors: list[str]) -> None:
    """Every locator segment must resolve to a real file, class and method.

    A leading ``path.py::Class::method`` sets the current file; later
    ``Class::method`` or ``::Class::method`` segments inherit it. The method
    must be owned by the named class.
    """
    current_file: Path | None = None
    current_classes: dict[str, set[str]] = {}
    last_owner: str | None = None
    for statement in locator.split(";"):
        for part in statement.split(" and "):
            part = part.strip()
            if not part:
                continue
            class_elided = part.startswith("::")
            segments = [seg for seg in part.split("::") if seg.strip()]
            if not segments:
                continue
            file_token = segments[0].split()[0] if " " in segments[0] else segments[0]
            if file_token.endswith(".py"):
                segments[0] = file_token
                current_file = root / file_token.removeprefix("./")
                if not current_file.is_file():
                    errors.append(f"locator file missing: {part}")
                    current_file = None
                    current_classes = {}
                    continue
                current_classes = class_method_index(root, current_file)
                segments = segments[1:]
            if current_file is None:
                errors.append(f"locator segment without a resolvable file: {part}")
                continue
            if not segments:
                continue
            if class_elided and last_owner:
                owner, method = last_owner, segments[0].split("(")[0].strip()
            else:
                owner = segments[0].split("(")[0].strip()
                method = (segments[1].split("(")[0].strip()
                          if len(segments) > 1 else None)
                last_owner = owner
            if owner and owner not in current_classes:
                errors.append(
                    f"class {owner} not found in {current_file.name}")
                continue
            if method and method not in current_classes[owner]:
                errors.append(
                    f"method {method} not owned by class {owner} "
                    f"in {current_file.name}")


def validate_coverage(index: dict, coverage: dict) -> list[str]:
    errors: list[str] = []
    if coverage.get("schema") != "incident-case-coverage/v2":
        errors.append("coverage schema is not incident-case-coverage/v2")
    if coverage.get("library_commit") != index.get("library_commit"):
        errors.append("coverage library commit differs from the frozen index")
    registry = index["case_registry"]["records"]
    legacy = index["legacy_source"]["records"]
    for rid, pin in registry.items():
        if pin.get("status") not in {"active", "superseded", "retired"}:
            errors.append(f"{rid}: invalid case status")
    for rid, pin in legacy.items():
        if pin.get("status") not in {"legacy-active", "legacy-superseded"}:
            errors.append(f"{rid}: invalid legacy status")
    retired = {rid for rid, pin in registry.items() if pin.get("status") == "retired"}
    if retired != set(RETIRED_CASE_PINS):
        errors.append("retired case inventory differs from the reviewed retirement pins")
    for rid, expected in RETIRED_CASE_PINS.items():
        record = registry.get(rid, {})
        if (record.get("status") != "retired" or record.get("retirement") != expected
                or record.get("record_sha256") != expected["sha256"]):
            errors.append(f"{rid}: retired source identity differs from its reviewed pin")
    for name, records, active_status in (("case_registry", registry, "active"),
                                          ("legacy_source", legacy, "legacy-active")):
        group = index[name]
        if group.get("raw_record_count") != len(records):
            errors.append(f"{name}: frozen record count differs from inventory")
        actual = sum(pin.get("status") == active_status for pin in records.values())
        if group.get("active_case_count") != actual:
            errors.append(f"{name}: frozen active count differs from inventory")
        if coverage.get("denominator", {}).get(name) != {"records": len(records), "active": actual}:
            errors.append(f"{name}: coverage denominator differs from inventory")

    case_rows = coverage.get("cases", [])
    legacy_rows = coverage.get("legacy", [])
    case_ids = [row.get("id") for row in case_rows]
    legacy_ids = [row.get("id") for row in legacy_rows]
    for label, values in (("cases", case_ids), ("legacy", legacy_ids)):
        duplicates = {v for v in values if values.count(v) > 1}
        if duplicates:
            errors.append(f"{label}: duplicate ids {sorted(duplicates)}")
    if set(case_ids) != set(registry):
        errors.append("case id set differs from the frozen registry: "
                      f"missing={sorted(set(registry)-set(case_ids))} "
                      f"extra={sorted(set(case_ids)-set(registry))}")
    if set(legacy_ids) != set(legacy):
        errors.append("legacy id set differs from the frozen legacy lineage")
    if len(case_rows) != index["case_registry"]["raw_record_count"]:
        errors.append("case row count differs from the frozen registry")
    if len(legacy_rows) != index["legacy_source"]["raw_record_count"]:
        errors.append("legacy row count differs from the frozen lineage")

    for row in case_rows:
        rid = row.get("id")
        pin = registry.get(rid)
        if pin is None:
            continue
        for field in ("title", "family", "runtime"):
            if row.get(field) != pin.get(field):
                errors.append(
                    f"{rid}: {field} differs from the frozen library record "
                    f"({row.get(field)!r} != {pin.get(field)!r})")
        if row.get("status") != pin.get("status"):
            errors.append(f"{rid}: status differs from the frozen library")
        if pin.get("status") == "retired":
            if row.get("retirement") != RETIRED_CASE_PINS.get(rid):
                errors.append(f"{rid}: retirement record differs from the reviewed source pin")
            continue
        if pin.get("status") == "superseded":
            if row.get("successor") != pin.get("successor"):
                errors.append(
                    f"{rid}: successor {row.get('successor')!r} is not the "
                    f"library's real successor {pin.get('successor')!r}")
            continue
        if row.get("successor"):
            errors.append(f"{rid}: active row must not claim a successor")
    for row in legacy_rows:
        lid = row.get("id")
        pin = legacy.get(lid)
        if pin is None:
            continue
        if row.get("status") != pin.get("status"):
            errors.append(f"{lid}: legacy status differs from the frozen lineage")
        if pin.get("status") == "legacy-superseded":
            if row.get("successor") != pin.get("successor"):
                errors.append(
                    f"{lid}: legacy successor is not the registry's real one")
    errors.extend(validate_rejected_intakes(index, case_ids))
    return errors


REJECTED_INTAKE_FIELDS = {"case_id", "path", "sha256", "kind", "successor"}
REJECTED_INTAKE_KINDS = {"invalid_intake", "unsupported_same_id_replacement"}


def validate_rejected_intakes(index: dict, case_ids: list) -> list[str]:
    """Library rejected intakes (cgeval-rejected-intakes/v1) are pinned by
    exact bytes and stay outside the denominator: a rejected id is never a
    registry record or coverage row, and its successor is a real record."""
    errors: list[str] = []
    entries = index.get("rejected_intakes", [])
    registry = index["case_registry"]["records"]
    if not isinstance(entries, list):
        return ["rejected_intakes must be a list"]
    seen_paths: set = set()
    for entry in entries:
        if not isinstance(entry, dict) or set(entry) != REJECTED_INTAKE_FIELDS:
            errors.append("rejected intake fields must match exactly")
            continue
        cid = entry["case_id"]
        if entry["kind"] not in REJECTED_INTAKE_KINDS:
            errors.append(f"{cid}: unknown rejected intake kind")
        if not (isinstance(entry["sha256"], str)
                and re.fullmatch(r"[0-9a-f]{64}", entry["sha256"])):
            errors.append(f"{cid}: rejected intake must pin an exact SHA-256")
        if entry["path"] in seen_paths:
            errors.append(f"{cid}: duplicate rejected intake path")
        seen_paths.add(entry["path"])
        if cid in registry or cid in case_ids:
            errors.append(f"{cid}: a rejected intake cannot be a case or coverage row")
        if entry["successor"] not in registry or entry["successor"] == cid:
            errors.append(f"{cid}: rejected intake successor is not a frozen record")
    return errors


def exception_index(exceptions: dict | None) -> dict[str, dict]:
    """Index exception entries by exact case id; duplicates are errors."""
    entries: dict[str, dict] = {}
    if not exceptions:
        return entries
    seen: set[str] = set()
    for item in exceptions.get("exceptions") or []:
        if not isinstance(item, dict):
            continue
        entry_id = item.get("id")
        if entry_id in seen:
            continue  # duplication is reported separately by the caller
        seen.add(entry_id)
        entries[entry_id] = item
    return entries


def check_exception_inventory(index: dict, exceptions: dict | None,
                              errors: list[str]) -> None:
    """Both directions: every exception entry must match one ACTIVE case id
    in the frozen index; duplicates and orphans are errors. The association
    is by exact case id, independent of any prose marker in the row."""
    registry = index.get("case_registry", {}).get("records", {})
    entries = (exceptions or {}).get("exceptions") or []
    seen: dict[str, int] = {}
    for item in entries:
        if not isinstance(item, dict):
            errors.append("exception entry is not an object")
            continue
        entry_id = item.get("id")
        seen[entry_id] = seen.get(entry_id, 0) + 1
        pin = registry.get(entry_id)
        if pin is None:
            errors.append(
                f"exception {entry_id!r} does not match any frozen case id")
        elif pin.get("status") != "active" and not (
                pin.get("status") == "retired" and entry_id in RETIRED_CASE_PINS):
            errors.append(
                f"exception {entry_id!r} matches a non-active case")
    for entry_id, count in seen.items():
        if count > 1:
            errors.append(
                f"exception {entry_id!r} appears {count} times; entries must "
                "be unique")


def validate_rows(rows: list, root: Path, errors: list[str],
                  exceptions: dict | None = None) -> dict[str, int]:
    verdicts: dict[str, int] = {}
    by_id = exception_index(exceptions)
    for row in rows:
        rid = row.get("id", "<unknown>")
        status = row.get("status")
        if status in INACTIVE_STATUSES:
            continue
        for field in REQUIRED_ACTIVE_FIELDS:
            if field not in row:
                errors.append(f"{rid}: missing field {field}")
        for field in ("current_contract", "trigger", "positive", "negative",
                      "test_locator"):
            if not str(row.get(field) or "").strip():
                errors.append(f"{rid}: empty {field}")
        verdict = row.get("final_verdict")
        if verdict not in VERDICTS:
            errors.append(f"{rid}: verdict not in vocabulary: {verdict}")
        else:
            verdicts[verdict] = verdicts.get(verdict, 0) + 1
        _check_result_alignment(rid, row, errors)
        if verdict == "pending":
            if not row.get("missing_evidence"):
                errors.append(f"{rid}: pending without missing_evidence")
            if "coordinator" not in str(row.get("owner") or ""):
                errors.append(f"{rid}: pending without coordinator owner")
        if verdict == "not_applicable":
            errors.append(f"{rid}: not_applicable requires a reviewed product "
                          "boundary; batch exclusions are not accepted here")
        # Exact case-id association, enforced in BOTH directions and
        # independent of any prose marker: a typed row field, a fixture
        # entry, or an approved verdict each demand the full pairing. This
        # is what defeats marker deletion followed by a pass flip, and the
        # typed row field survives even a deleted fixture.
        declared = row.get("incomplete_exception")
        if declared is not None and declared != rid:
            errors.append(
                f"{rid}: incomplete_exception {declared!r} is a cross-case "
                "reference; it must be the row's own exact case id")
        entry = by_id.get(rid) if declared is None else by_id.get(declared, by_id.get(rid))
        if entry is not None or declared is not None:
            if verdict != "excluded_incomplete":
                errors.append(
                    f"{rid}: case has an incomplete-case exception; the row "
                    f"must be excluded_incomplete, not {verdict!r}")
        if verdict == "excluded_incomplete":
            if entry is None:
                errors.append(
                    f"{rid}: excluded_incomplete requires a reviewed "
                    "incomplete-case exception entry with the exact case id")
            elif entry.get("status") != "approved":
                errors.append(
                    f"{rid}: exception entry is not approved; the row stays "
                    "pending until the coordinator approves it")
        missing = " ".join(str(item) for item in (row.get("missing_evidence") or []))
        if "incomplete-exception:" in missing and entry is None \
                and declared is None:
            _check_incomplete_exception(rid, missing, exceptions, errors, root)
        resolve_locator(root, str(row.get("test_locator") or ""), errors)
    return verdicts


INCOMPLETE_EXCEPTION_MARKER = "incomplete-exception:"


def _check_incomplete_exception(rid: str, missing: str,
                                exceptions: dict | None,
                                errors: list[str],
                                root: Path) -> None:
    """A row citing an incomplete-case exception must reference a reviewed
    entry with the required fields; the exception stays pending, never a
    pass, and its retained generic boundary must really resolve."""
    entry_id = None
    for token in missing.split():
        if token.startswith(INCOMPLETE_EXCEPTION_MARKER):
            entry_id = token[len(INCOMPLETE_EXCEPTION_MARKER):]
            break
    entries = {item.get("id"): item
               for item in ((exceptions or {}).get("exceptions") or [])
               if isinstance(item, dict)}
    entry = entries.get(entry_id)
    if entry is None:
        errors.append(
            f"{rid}: incomplete-exception reference {entry_id!r} has no "
            "reviewed entry in the exceptions fixture")
        return
    for field in ("kind", "missing", "sources_checked",
                  "why_no_faithful_oracle", "retained_generic_boundary",
                  "counts_as", "status"):
        if not entry.get(field):
            errors.append(
                f"{rid}: exception {entry_id} is missing field {field}")
    if "pass" in str(entry.get("counts_as", "")).lower() \
            and "never" not in str(entry.get("counts_as", "")).lower():
        errors.append(
            f"{rid}: exception {entry_id} must not count as a pass")
    boundary = entry.get("retained_generic_boundary") or {}
    locator = str(boundary.get("test_locator") or "")
    if locator:
        resolve_locator(root, locator, errors)


def locator_nodeids(locator: str) -> list[str]:
    """Expand a locator into every file::Class::method nodeid it names.

    Both ';' and ' and ' separate REQUIRED entries; class-elided '::method'
    inherits the current file and class. Non-test tool references (e.g. a
    benchmark CLI line) are skipped for execution but must still resolve
    structurally via resolve_locator.
    """
    nodeids: list[str] = []
    current_file = None
    last_owner = None
    for statement in locator.split(";"):
        for part in statement.split(" and "):
            part = part.strip()
            if not part:
                continue
            class_elided = part.startswith("::")
            segments = [seg for seg in part.split("::") if seg.strip()]
            if not segments:
                continue
            file_token = segments[0].split()[0] if " " in segments[0] else segments[0]
            if file_token.endswith(".py"):
                current_file = file_token
                segments = segments[1:]
                last_owner = None
            if current_file is None or not segments:
                continue
            if class_elided and last_owner:
                owner, method = last_owner, segments[0].split("(")[0].strip()
            else:
                owner = segments[0].split("(")[0].strip()
                method = (segments[1].split("(")[0].strip()
                          if len(segments) > 1 else None)
                last_owner = owner
            if method:
                nodeids.append(f"{current_file}::{owner}::{method}")
    return nodeids


def execute_receipts(root: Path, rows: list, errors: list[str]) -> dict:
    """Run EVERY required nodeid per active row; aggregate per row.

    Receipts are cached per nodeid (dedup allowed across rows, omission
    forbidden) and each receipt binds the exact test-file bytes it ran.
    """
    import hashlib

    cache: dict[str, dict] = {}
    receipts = {}
    for row in rows:
        if row.get("status") in INACTIVE_STATUSES:
            continue
        nodeids = locator_nodeids(str(row.get("test_locator") or ""))
        if not nodeids:
            receipts[row["id"]] = {"executed": False,
                                   "reason": "no in-repo test nodeid"}
            errors.append(f"{row['id']}: no executable in-repo nodeid")
            continue
        row_receipt = {"executed": True, "nodeids": nodeids,
                       "results": {}, "file_digests": {}}
        for nodeid in nodeids:
            record = cache.get(nodeid)
            if record is None:
                file_path = root / nodeid.split("::")[0]
                digest = (hashlib.sha256(file_path.read_bytes()).hexdigest()
                          if file_path.is_file() else None)
                import tempfile

                with tempfile.TemporaryDirectory(prefix="cg-receipt-") as tmp:
                    junit = Path(tmp) / "report.xml"
                    completed = subprocess.run(
                        [sys.executable, "-m", "pytest", "-q", nodeid,
                         "--no-header", f"--junitxml={junit}"],
                        cwd=root, capture_output=True, text=True, timeout=900)
                    outcome = _pytest_node_outcome(nodeid, completed, junit)
                record = {"returncode": completed.returncode,
                          "outcome": outcome,
                          "file_sha256": digest,
                          "tail": (completed.stdout.strip().splitlines()[-1:]
                                   or [""])}
                cache[nodeid] = record
            row_receipt["results"][nodeid] = record["returncode"]
            row_receipt["outcomes"] = row_receipt.get("outcomes", {})
            row_receipt["outcomes"][nodeid] = record["outcome"]
            row_receipt["file_digests"][nodeid] = record["file_sha256"]
            # A required nodeid must actually PASS. A skip, xfail, or zero
            # collection exits 0 but is NOT an executed assertion.
            if record["outcome"] != "passed":
                errors.append(
                    f"{row['id']}: required nodeid not passed "
                    f"({record['outcome']}): {nodeid}")
        receipts[row["id"]] = row_receipt
    return receipts


def _pytest_node_outcome(nodeid: str, completed, junit: Path) -> str:
    """Classify one required nodeid from a machine-readable JUnit XML report.

    The nodeid must actually pass: the report binds the exact
    classname+name, any failure/error/skip child fails it, and a nonzero
    subprocess exit fails the whole node even when the XML is ambiguous
    (setup/teardown errors included).
    """
    if completed.returncode != 0:
        # A nonzero exit with a passed-looking XML (e.g. teardown error)
        # is a failure of the required node, never a pass.
        if junit.is_file():
            try:
                root = ET.parse(junit).getroot()
            except ET.ParseError:
                return "failed"
            if _junit_node_passed(root, nodeid) and not _junit_has_bad_child(
                    root, nodeid):
                return "error"  # pass surface but process failed: teardown
        return "failed"
    if not junit.is_file():
        return "not_collected"
    try:
        root = ET.parse(junit).getroot()
    except ET.ParseError:
        return "failed"
    if not _junit_has_node(root, nodeid):
        return "not_collected"
    if _junit_has_bad_child(root, nodeid):
        child = _junit_bad_child(root, nodeid)
        return {"failure": "failed", "error": "error",
                "skipped": "skipped"}.get(child, "failed")
    return "passed"


def _junit_matches(case, nodeid: str) -> bool:
    file_path = nodeid.split("::")[0].replace(".py", "").replace("/", ".")
    parts = nodeid.split("::")
    classname = case.get("classname", "")
    name = case.get("name", "")
    want_name = parts[-1]
    if len(parts) == 3:
        want_class = parts[1]
        return (name == want_name
                and (classname == f"{file_path}.{want_class}"
                     or classname.endswith(f".{want_class}")
                     or classname == want_class))
    return name == want_name and (classname == file_path
                                   or classname.endswith(file_path))


def _junit_cases(root, nodeid: str):
    return [case for case in root.iter("testcase")
            if _junit_matches(case, nodeid)]


def _junit_has_node(root, nodeid: str) -> bool:
    return bool(_junit_cases(root, nodeid))


def _junit_bad_child(root, nodeid: str) -> str | None:
    for case in _junit_cases(root, nodeid):
        for child in case:
            if child.tag in {"failure", "error", "skipped"}:
                return child.tag
    return None


def _junit_has_bad_child(root, nodeid: str) -> bool:
    return _junit_bad_child(root, nodeid) is not None


def _junit_node_passed(root, nodeid: str) -> bool:
    return (_junit_has_node(root, nodeid)
            and not _junit_has_bad_child(root, nodeid))


def release_gate_failures(summary: dict, active_ids: list) -> list[str]:
    """Why a validation report cannot release; empty only when it can.

    A valid report (rc 0) is necessary, not sufficient: pending rows, a
    missing or partial receipt inventory, or any non-passed node (skip,
    xfail, error, zero collection) keeps the historical gate closed.
    """
    failures: list[str] = []
    if not summary.get("valid") or summary.get("errors"):
        failures.append("validation report is not valid")
    gate = summary.get("release_gate") or {}
    if gate.get("closes_release_gate") is not True:
        blocking = gate.get("blocking_rows") or []
        failures.append(f"closes_release_gate is not true ({len(blocking)} "
                        f"blocking rows: {', '.join(map(str, blocking))})")
    if not (summary.get("candidate_binding") or {}).get("prepared_source_sha256"):
        failures.append("report has no candidate binding")
    receipts = summary.get("execution_receipts")
    if not receipts:
        return failures + ["no execution receipts (run with --execute)"]
    missing = sorted(str(rid) for rid in active_ids if rid not in receipts)
    if missing:
        failures.append(f"no receipt for active rows: {', '.join(missing)}")
    for rid, receipt in sorted(receipts.items()):
        outcomes = receipt.get("outcomes") or {}
        nodeids = receipt.get("nodeids") or []
        if (not receipt.get("executed") or not nodeids
                or set(outcomes) != set(nodeids)):
            failures.append(f"{rid}: incomplete execution receipt")
            continue
        bad = sorted(f"{node}={outcome}" for node, outcome in outcomes.items()
                     if outcome != "passed")
        if bad:
            failures.append(f"{rid}: required nodes did not pass: {', '.join(bad)}")
    return failures


def prepared_source_identity(root: Path) -> dict:
    """Canonical prepared-source identity; delegates to the ONE shared
    implementation in tools/validation/acceptance_identity.py (v2: HEAD
    bound, --untracked-files=all, explicit delete/rename/symlink bindings,
    unknown file types rejected)."""
    import importlib.util

    spec = importlib.util.spec_from_file_location(
        "acceptance_identity",
        root / "tools" / "validation" / "acceptance_identity.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.prepared_source_identity(root)


def build_execution_receipt(rows: list, receipts: dict, identity: dict,
                            inputs_before: dict, inputs_after: dict,
                            report_sha256: str) -> dict:
    """Bind the existing owner report to the complete frozen input inventory."""
    nodes = []
    for row in rows:
        if row.get("status") in INACTIVE_STATUSES:
            continue
        result = receipts.get(row.get("id")) or {}
        for node in result.get("nodeids") or []:
            nodes.append({
                "row": row["id"], "node": node,
                "exit_code": result.get("results", {}).get(node),
                "test_sha256": result.get("file_digests", {}).get(node),
            })
    return {"schema": "cg-behavior-execution-receipt/v2",
            "candidate_binding": identity, "inputs_before": inputs_before,
            "inputs_after": inputs_after, "report_sha256": report_sha256,
            "nodes": nodes}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", nargs="?", default=".")
    parser.add_argument("--library-root", type=Path,
                        help="verify pinned retired-case source bytes against the canonical library")
    parser.add_argument("--index",
                        default="tests/fixtures/incidents/library_case_index.json")
    parser.add_argument("--coverage",
                        default="tests/fixtures/incidents/historical_case_coverage.json")
    parser.add_argument(
        "--exceptions",
        default="tests/fixtures/incidents/incomplete_case_exceptions.json",
        help="reviewed incomplete-case exception entries; a coverage row "
             "citing incomplete-exception:<id> must match an entry here")
    parser.add_argument("--execute", action="store_true",
                        help="run every required in-repo nodeid of each active "
                             "row and require a passing execution receipt")
    parser.add_argument("--evidence-receipt", type=Path, default=None,
                        help="with --execute, also write the owner execution "
                             "receipt (cg-behavior-execution-receipt/v1) for "
                             "the behavior-evidence reuse consumer")
    parser.add_argument("--evidence-environment-id", default=None,
                        help="reviewed external input identity (SHA-256)")
    parser.add_argument("--release-gate", action="store_true",
                        help="release consumer: exit 3 unless --execute ran, "
                             "the report is valid, closes_release_gate is true "
                             "and every required node of every active row passed")
    parser.add_argument("--report")
    args = parser.parse_args()
    root = Path(args.root).resolve()
    evidence_helper = None
    inputs_before = None
    if args.evidence_receipt:
        if not (args.execute and args.release_gate and args.report
                and args.evidence_environment_id):
            print("ERROR: reusable receipt requires --execute --release-gate "
                  "--report and --evidence-environment-id", file=sys.stderr)
            return 2
        report_path = Path(args.report).resolve()
        receipt_path = args.evidence_receipt.resolve()
        if (report_path == receipt_path or report_path.is_relative_to(root)
                or receipt_path.is_relative_to(root)
                or report_path.exists() or receipt_path.exists()):
            print("ERROR: evidence paths must be distinct, unused, and outside "
                  "the repository", file=sys.stderr)
            return 2
        import importlib.util
        spec = importlib.util.spec_from_file_location(
            "behavior_evidence_reuse", root / "tools/validation/behavior_evidence_reuse.py")
        evidence_helper = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(evidence_helper)
        try:
            inputs_before = evidence_helper.freeze_inputs(root, args.evidence_environment_id)
        except (OSError, ValueError, subprocess.CalledProcessError) as exc:
            print(f"ERROR: evidence input freeze: {exc}", file=sys.stderr)
            return 2
    index = json.loads((root / args.index).read_text(encoding="utf-8"))
    coverage = json.loads((root / args.coverage).read_text(encoding="utf-8"))
    exceptions_path = root / args.exceptions
    exceptions = (json.loads(exceptions_path.read_text(encoding="utf-8"))
                  if exceptions_path.is_file() else None)
    global WINDOWS_NOT_REQUIRED_FROZEN
    WINDOWS_NOT_REQUIRED_FROZEN = set(
        index.get("windows_not_required_case_ids") or set())
    errors = validate_coverage(index, coverage)
    retirement_source_status = "not_checked"
    if args.library_root is not None:
        retirement_errors = validate_retirement_sources(args.library_root.resolve())
        errors.extend(retirement_errors)
        retirement_source_status = "failed" if retirement_errors else "passed"
    if exceptions is not None:
        check_exception_inventory(index, exceptions, errors)
    rows = coverage.get("cases", []) + coverage.get("legacy", [])
    verdicts = validate_rows(rows, root, errors, exceptions)
    controls = retired_control_rows(rows)
    for control in controls:
        resolve_locator(root, control["test_locator"], errors)
    receipts = execute_receipts(root, rows + controls, errors) if args.execute else None
    expected = (index["case_registry"]["active_case_count"]
                + index["legacy_source"]["active_case_count"])
    adjudicated = sum(verdicts.values())
    if adjudicated != expected:
        errors.append(f"adjudicated rows {adjudicated} != active denominator "
                      f"{expected}")
    if receipts:
        for rid, receipt in receipts.items():
            for nodeid, digest in (receipt.get("file_digests") or {}).items():
                file_path = root / nodeid.split("::")[0]
                current = (hashlib.sha256(file_path.read_bytes()).hexdigest()
                           if file_path.is_file() else None)
                if digest != current:
                    errors.append(
                        f"{rid}: stale receipt for {nodeid} (file bytes "
                        "changed after execution)")

    identity = prepared_source_identity(root)
    summary = {
        "schema": "incident-coverage-validation/v3",
        "library_commit": index.get("library_commit"),
        "candidate_binding": identity,
        "denominator": {"registry": index["case_registry"],
                         "legacy": index["legacy_source"],
                         "active_total": expected},
        "adjudicated": adjudicated, "verdicts": verdicts,
        "superseded_attributed": sum(row.get("status") in {"superseded", "legacy-superseded"} for row in rows),
        "retired": sorted(row["id"] for row in rows if row.get("status") == "retired"),
        "retirement_source_status": retirement_source_status,
        "retained_controls": controls,
        "incomplete_exceptions": sorted(
            {token[len(INCOMPLETE_EXCEPTION_MARKER):]
             for row in rows if row.get("status") not in INACTIVE_STATUSES
             for token in " ".join(str(x) for x in (row.get("missing_evidence") or [])).split()
             if token.startswith(INCOMPLETE_EXCEPTION_MARKER)}),
        "release_gate": {
            "rule": "close only when zero pending/executed_fail rows remain, "
                    "all other active rows are executed_pass/analogue_only, "
                    "and every excluded_incomplete row has an approved entry; "
                    "excluded_incomplete is counted separately and never as a pass",
            "blocking_rows": sorted(
                row.get("id") for row in rows
                if row.get("status") not in INACTIVE_STATUSES
                and row.get("final_verdict") in ("pending", "executed_fail")),
            "excluded_incomplete": sorted(
                row.get("id") for row in rows
                if row.get("status") not in INACTIVE_STATUSES
                and row.get("final_verdict") == "excluded_incomplete"),
            "passes": verdicts.get("executed_pass", 0)
                      + verdicts.get("analogue_only", 0),
            "closes_release_gate": (
                verdicts.get("pending", 0) == 0
                and verdicts.get("executed_fail", 0) == 0
                and errors == []),
        },
        "execution_receipts": receipts,
        "errors": errors, "valid": not errors,
    }
    inputs_after = None
    if evidence_helper is not None:
        try:
            inputs_after = evidence_helper.freeze_inputs(root, args.evidence_environment_id)
            if inputs_before != inputs_after or identity.get("head") != inputs_before["source"]["head"]:
                errors.append("source or reviewed environment changed during execution")
        except (OSError, ValueError, subprocess.CalledProcessError) as exc:
            errors.append(f"evidence input freeze failed: {exc}")
        summary["valid"] = not errors
        if errors:
            summary["release_gate"]["closes_release_gate"] = False
    gate_failures: list[str] = []
    if args.release_gate:
        active_ids = [row.get("id") for row in rows
                      if row.get("status") not in INACTIVE_STATUSES]
        active_ids.extend(control["id"] for control in controls)
        gate_failures = release_gate_failures(summary, active_ids)
        summary["release_gate"]["consumer"] = {
            "mode": "release", "passed": not gate_failures,
            "failures": gate_failures}
    print(json.dumps(summary, indent=2, default=str))
    if args.report:
        if evidence_helper is not None:
            Path(args.report).parent.mkdir(parents=True, exist_ok=True)
            with Path(args.report).open("x", encoding="utf-8") as output:
                output.write(json.dumps(summary, indent=2, default=str))
        else:
            Path(args.report).write_text(
                json.dumps(summary, indent=2, default=str), encoding="utf-8")
    if evidence_helper is not None and not errors and not gate_failures:
        receipt = build_execution_receipt(rows + controls, receipts or {}, identity,
                                          inputs_before, inputs_after,
                                          evidence_helper.file_digest(Path(args.report)))
        args.evidence_receipt.parent.mkdir(parents=True, exist_ok=True)
        with args.evidence_receipt.open("x", encoding="utf-8") as output:
            json.dump(receipt, output, indent=2)
            output.write("\n")
        print(f"owner_report_sha256={receipt['report_sha256']}", file=sys.stderr)
        print(f"owner_receipt_sha256={evidence_helper.file_digest(args.evidence_receipt)}",
              file=sys.stderr)
    if errors:
        for error in errors:
            print(f"ERROR: {error}", file=sys.stderr)
        return 1
    if gate_failures:
        for failure in gate_failures:
            print(f"RELEASE GATE: {failure}", file=sys.stderr)
        return 3
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
