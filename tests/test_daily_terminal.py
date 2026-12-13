"""Exercise real terminal scripts with a read-only oracle; never open a GUI."""
from __future__ import annotations

import json
import os
import plistlib
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from tools.validation import daily_exit_host as host
from tools.validation import daily_terminal as terminal
from tools.validation import daily_upgrade as daily


class TerminalTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.work = Path(temp.name).resolve() / "私有 ' directory"
        self.work.mkdir(mode=0o700)
        self.arguments = ["--plan", str(self.work / "plan’ $(printf text) ' 1.json"),
                          "--output", str(self.work / "results"), "--one-exit"]
        self.words = ["--probe-runtime", *self.arguments]

    def oracle(self, command):
        result = subprocess.run(command, capture_output=True, timeout=60, cwd=self.work,
                                env={**os.environ, "CG_DAILY_LAUNCHER_PROBE": "1"})
        self.assertEqual(result.returncode, 0, result.stderr)
        record = json.loads(result.stdout.decode("utf-8-sig").splitlines()[0])
        self.assertEqual(record, {"argv": self.arguments, "cwd": str(daily.ROOT),
                                  "python": daily._interpreter_identity()})
        self.assertFalse((self.work / "results").exists())

    @unittest.skipUnless(os.name == "posix", "POSIX shell")
    def test_posix_handoff_native_argv(self):
        script = self.work / "test.command"
        script.write_bytes(terminal._script(self.words, windows=False).encode("utf-8"))
        self.oracle(["/bin/sh", str(script)])

    @unittest.skipUnless(os.name == "nt", "Windows PowerShell")
    def test_powershell_handoff_native_argv(self):
        script = self.work / "test.ps1"
        script.write_bytes(terminal._script(self.words, windows=True).encode("ascii"))
        shells = [Path(os.environ["SYSTEMROOT"]) / "System32/WindowsPowerShell/v1.0/powershell.exe"]
        if shutil.which("pwsh"):
            shells.append(Path(shutil.which("pwsh")))
        for shell in shells:
            with self.subTest(shell=shell):
                self.oracle([str(shell), "-NoProfile", "-NonInteractive", "-File", str(script)])

    @unittest.skipUnless(sys.platform == "darwin", "native macOS private launcher")
    def test_staging_is_exclusive_and_modified_script_cannot_launch(self):
        first = terminal.stage(self.work, self.words)
        second = terminal.stage(self.work, self.words)
        self.assertNotEqual(first[0], second[0])
        self.assertEqual(first[0].stat().st_mode & 0o777, 0o700)
        first[0].write_bytes(b"altered")
        with mock.patch.object(terminal.subprocess, "run") as launch:
            with self.assertRaises(daily.UpgradeError):
                terminal.launch(first, {})
            launch.assert_not_called()
            terminal.launch(second, {})
            self.assertEqual(launch.call_args.args[0][-1], str(second[0]))

    @unittest.skipUnless(sys.platform == "darwin", "native macOS private launcher")
    def test_staging_must_match_requested_bytes_before_handoff(self):
        with mock.patch.object(daily.base, "sha", return_value="0" * 64):
            with self.assertRaisesRegex(daily.UpgradeError, "differs from request"):
                terminal.stage(self.work, self.words)

    def test_store_path_requires_current_registration_only_for_packaged_app(self):
        with mock.patch.object(host.sys, "platform", "win32"), \
                mock.patch.object(host, "_app_id", return_value="Family!App") as app_id:
            self.assertIsNone(host.registered_app(self.work / "Desktop.exe"))
            path = self.work / "WindowsApps" / "Package" / "Desktop.exe"
            self.assertEqual(host.registered_app(path), "Family!App")
            app_id.assert_called_once_with(path)

    def test_only_pinned_identity_can_launch_and_already_running_is_left_alone(self):
        file = self.work / "Desktop.exe"
        file.write_bytes(b"fixture")
        publisher = {"verified": True, "identity": "fixture"}
        subject = {"desktop_executable": {"path": str(file), "publisher": publisher,
                                           "sha256": daily._sha_loose(file)},
                   "host_tools": {}, "sandbox_markers": []}
        expected = ("appx", "Fixture_App!Desktop")
        with (
            mock.patch.object(daily, "_host_publisher", return_value=publisher),
            mock.patch.object(host, "activation", return_value=expected),
            mock.patch.object(daily, "_host_inventory", return_value={"status": "running"}) as inventory,
            mock.patch.object(host.os, "startfile", create=True) as launch,
        ):
            self.assertEqual(host.reopen(subject, expected), "already_running")
            inventory.return_value = {"status": "unknown"}
            with self.assertRaises(daily.UpgradeError):
                host.reopen(subject, expected)
            inventory.return_value = {"status": "absent"}
            with self.assertRaises(daily.UpgradeError):
                host.reopen(subject, ("appx", "Different!Desktop"))
            launch.assert_not_called()
            self.assertEqual(host.reopen(subject, expected), "requested")
            launch.assert_called_once_with("shell:AppsFolder\\Fixture_App!Desktop")
            file.write_bytes(b"replacement")
            with self.assertRaises(daily.UpgradeError):
                host.reopen(subject, expected)
            self.assertEqual(launch.call_count, 1)

    @unittest.skipUnless(sys.platform == "darwin", "macOS activation")
    def test_bundle_executable_and_issuer_must_match(self):
        bundle = self.work / "Fixture.app"
        executable = bundle / "Contents/MacOS/Desktop"
        executable.parent.mkdir(parents=True)
        executable.touch()
        info = bundle / "Contents/Info.plist"
        publisher = {"verified": True, "identity": "SAME"}
        subject = {"desktop_executable": {"path": str(executable), "publisher": publisher},
                   "host_tools": {}}
        with mock.patch.object(daily, "_host_publisher", return_value=publisher) as verify:
            info.write_bytes(plistlib.dumps({"CFBundleExecutable": "Different"}))
            with self.assertRaises(daily.UpgradeError):
                host.activation(subject)
            info.write_bytes(plistlib.dumps({"CFBundleExecutable": "Desktop"}))
            self.assertEqual(host.activation(subject), ("app", str(bundle)))
            self.assertEqual(verify.call_args.kwargs["expected_team"], "SAME")
            verify.return_value = {"verified": True, "identity": "DIFFERENT"}
            with self.assertRaises(daily.UpgradeError):
                host.activation(subject)

    def test_ambiguous_app_id_cannot_activate(self):
        with mock.patch.dict(os.environ, {"SystemRoot": str(self.work)}):
            for data in (b"", b"Family!One\nFamily!Two", b"Family!App /extra"):
                with mock.patch.object(daily, "_probe_run",
                                       return_value=subprocess.CompletedProcess([], 0, data)):
                    with self.assertRaises(daily.UpgradeError):
                        host._app_id(self.work / "Desktop.exe")
