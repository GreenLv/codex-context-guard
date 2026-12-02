"""Protect the scan gate and the absence of default external submission."""
import unittest
from pathlib import Path
from unittest.mock import patch
from urllib.error import URLError

from tools.validation import hol_action, hol_fast_forward

ROOT = Path(__file__).resolve().parents[1]


class HolWorkflowContractTests(unittest.TestCase):
    def setUp(self):
        self.workflow = (ROOT / ".github/workflows/hol-plugin-scanner.yml").read_text()

    def test_scan_gate_and_pinned_inputs_are_preserved(self):
        self.assertRegex(
            self.workflow,
            r"(?m)^[ \t]*uses: hashgraph-online/ai-plugin-scanner-action@"
            r"[0-9a-f]{40}(?:[ \t]+#[^\n]*)?$",
        )
        for expected in (
            'plugin_dir: "."', "mode: scan", "install_cisco: true",
            'cisco_skill_scan: "on"', "min_score: 80", "fail_on_severity: high",
            "format: sarif", "upload_sarif: true", "output: ai-plugin-scanner.sarif",
            "registry_payload_output: hol-registry-payload.json"):
            self.assertIn(expected, self.workflow)
        for forbidden in ("continue-on-error", "mode: submit", "trust_repository_policy: true"):
            self.assertNotIn(forbidden, self.workflow)

    def test_submission_remains_explicit_manual_opt_in_with_restricted_secret(self):
        self.assertIn("type: boolean\n        default: false", self.workflow)
        self.assertIn("submission_enabled: ${{ github.event_name == 'workflow_dispatch' && inputs.refresh_registry }}", self.workflow)
        self.assertIn("submission_token: ${{ github.event_name == 'workflow_dispatch' && inputs.refresh_registry && secrets.AWESOME_CODEX_PLUGINS_TOKEN || '' }}", self.workflow)
        self.assertEqual(self.workflow.count("secrets."), 1)
        self.assertNotIn("issues: write", self.workflow)
        self.assertNotIn("pull-requests: write", self.workflow)

    def test_failed_scan_cannot_be_promoted_by_always_upload(self):
        self.assertIn("SCANNER_OUTCOME: ${{ steps.scanner.outcome }}", self.workflow)
        self.assertIn('--scanner-outcome "$SCANNER_OUTCOME"', self.workflow)
        self.assertIn("set -euo pipefail", self.workflow)
        self.assertIn("if: ${{ always() && steps.checkout.outcome == 'success' }}", self.workflow)
        self.assertIn("if: ${{ always() && steps.evidence.outputs.companion_path != '' }}", self.workflow)

    def test_upload_is_pinned_and_only_uses_validated_whitelist_outputs(self):
        self.assertIn("actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9", self.workflow)
        block = self.workflow.split("          path: |\n", 1)[1].split("          if-no-files-found:", 1)[0]
        self.assertEqual(block.strip().splitlines(), [
            "${{ steps.evidence.outputs.companion_path }}",
            "            ${{ steps.evidence.outputs.sarif_path }}",
            "            ${{ steps.evidence.outputs.payload_path }}"])
        self.assertIn("if-no-files-found: error", self.workflow)
        self.assertIn("retention-days: 30", self.workflow)
        self.assertNotIn("path: .", self.workflow)

    def test_identity_arguments_are_bound_to_workflow_not_payload_rewrites(self):
        self.assertIn("SOURCE_SHA: ${{ github.sha }}", self.workflow)
        self.assertIn("SOURCE_REPOSITORY: ${{ github.repository }}", self.workflow)
        self.assertIn("EXPECTED_SCANNER_VERSION: ${{ steps.scanner_version.outputs.version }}", self.workflow)
        self.assertIn('--expected-source-sha "$SOURCE_SHA"', self.workflow)
        self.assertIn('--expected-repository "$SOURCE_REPOSITORY"', self.workflow)
        self.assertIn('--expected-scanner-version "$EXPECTED_SCANNER_VERSION"', self.workflow)
        self.assertIn('python -B -m tools.validation.hol_action >> "$GITHUB_OUTPUT"', self.workflow)
        self.assertLess(self.workflow.index("id: scanner_version"), self.workflow.index("id: scanner\n"))
        self.assertNotIn("gh ", self.workflow)
        self.assertNotIn("workflow run", self.workflow)


class HolActionMetadataTests(unittest.TestCase):
    def setUp(self):
        sha = "a" * 40
        self.workflow = f"        uses: {hol_action.UPSTREAM_ACTION}@{sha} # v1.2.821\n".encode()
        self.url = f"https://raw.githubusercontent.com/{hol_action.UPSTREAM_ACTION}/{sha}/scanner-version.txt"

    @patch.object(hol_action, "urlopen")
    def test_patch_pin_alone_can_select_a_different_scanner(self, fetch):
        next_sha = "b" * 40
        next_workflow = self.workflow.replace(b"a" * 40, next_sha.encode()).replace(b"1.2.821", b"1.2.822")
        next_url = self.url.replace("a" * 40, next_sha)
        self.assertEqual(hol_fast_forward.changed_pin(self.workflow, next_workflow), ("1.2.822", next_sha))

        response = fetch.return_value.__enter__.return_value
        response.status = 200
        response.geturl.side_effect = [self.url, next_url]
        response.read.side_effect = [b"3.61.0\n", b"4.0.0\n"]
        self.assertEqual(hol_action.scanner_version(self.workflow), "3.61.0")
        self.assertEqual(hol_action.scanner_version(next_workflow), "4.0.0")
        self.assertEqual([call.args[0] for call in fetch.call_args_list], [self.url, next_url])

    @patch.object(hol_action, "urlopen")
    def test_requires_a_single_immutable_action_pin(self, fetch):
        for workflow in (b"", self.workflow * 2, self.workflow.replace(b"a" * 40, b"v1.2.821")):
            with self.subTest(workflow=workflow), self.assertRaisesRegex(hol_action.MetadataError, "one full Action pin"):
                hol_action.scanner_version(workflow)
        fetch.assert_not_called()

    @patch.object(hol_action, "urlopen")
    def test_rejects_malformed_or_wrong_source_metadata(self, fetch):
        response = fetch.return_value.__enter__.return_value
        response.status = 200
        response.geturl.return_value = self.url
        for raw in (b"", b"3.61.0\nversion=4.0.0\n", b"\xff", b"1" * 64 + b".2.3"):
            with self.subTest(raw=raw), self.assertRaises(hol_action.MetadataError):
                response.read.return_value = raw
                hol_action.scanner_version(self.workflow)
        response.geturl.return_value = self.url.replace("a" * 40, "main")
        response.read.return_value = b"3.61.0\n"
        with self.assertRaisesRegex(hol_action.MetadataError, "unexpected upstream metadata response"):
            hol_action.scanner_version(self.workflow)
        fetch.side_effect = URLError("unavailable")
        with self.assertRaisesRegex(hol_action.MetadataError, "could not read upstream scanner metadata"):
            hol_action.scanner_version(self.workflow)


if __name__ == "__main__":
    unittest.main()
