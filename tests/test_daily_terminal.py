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
from tools.validation import daily_store as store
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
        registration = store.parse(b"Pkg|Family!App|default")
        with mock.patch.object(host.sys, "platform", "win32"), \
                mock.patch.object(store, "registered", return_value=registration) as app_id:
            self.assertIsNone(host.registered_app(self.work / "Desktop.exe"))
            path = self.work / "WindowsApps" / "Package" / "Desktop.exe"
            self.assertEqual(host.registered_app(path), registration)
            app_id.assert_called_once_with(path)

    def test_only_pinned_identity_can_launch_and_already_running_is_left_alone(self):
        file = self.work / "Desktop.exe"
        file.write_bytes(b"fixture")
        publisher = {"verified": True, "identity": "fixture"}
        subject = {"desktop_executable": {"path": str(file), "publisher": publisher,
                                           "sha256": daily._sha_loose(file)},
                   "host_tools": {}, "sandbox_markers": []}
        expected = ("appx", store.target(file, store.parse(b"Pkg|Fixture_App!Desktop|default")))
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
                        store.registered(self.work / "Desktop.exe")


class StoreTests(unittest.TestCase):
    path = Path("Desktop.exe")
    visible = b"Pkg|Family!Main|default"
    hidden = b"Pkg|Family!Helper|none"

    def setUp(self):
        self.dual = store.parse(self.hidden + b"\r\n" + self.visible + b"\r\n")
        self.rows = {10: (1, 5, ("Pkg", "Family!Main")), 11: (10, 6, None)}

    def test_only_current_package_and_distinct_valid_ids(self):
        for extra in (self.visible, b"Pkg|Family!main|none", b"Other|Family!More|default",
                      b"Pkg|Other!More|default", b"Pkg|Family!Bad /extra|default",
                      b"Pkg|Family!More|invalid", b"Pkg|Family!More!Bad|none", b"\xff"):
            with self.subTest(extra=extra), self.assertRaises(daily.UpgradeError):
                store.parse(self.visible + b"\n" + extra)
        with mock.patch.dict(os.environ, {"SystemRoot": "System"}), \
                mock.patch.object(daily, "_probe_run", return_value=subprocess.CompletedProcess([], 1, self.visible)), \
                self.assertRaises(daily.UpgradeError):
            store.registered(self.path)

    def test_process_proves_target_even_if_it_is_not_the_first_entry(self):
        reordered = store.parse(self.visible + b"\n" + self.hidden)
        self.assertEqual(self.dual, reordered)
        with mock.patch.object(store, "_snapshot", side_effect=[self.rows, self.rows]) as query:
            target = store.target(self.path, self.dual)
            self.assertEqual(target.identifier, "Family!Main")
            self.assertEqual(store.target(self.path, reordered, target), target)
            self.assertEqual(store.target(self.path, store.parse(self.visible)).identifier, "Family!Main")
            self.assertEqual(query.call_count, 2)
            for changed in (self.visible, self.visible + b"\nPkg|Family!Other|none",
                            self.visible + b"\nPkg|Family!Helper|default",
                            b"Other|Family!Main|default"):
                with self.assertRaises(daily.UpgradeError):
                    store.target(self.path, store.parse(changed), target)

    def test_hidden_only_is_registered_but_never_automatically_launched(self):
        registration = store.parse(self.hidden)
        with self.assertRaisesRegex(daily.UpgradeError, "--no-reopen"):
            store.target(self.path, registration)

    def test_missing_conflicting_hidden_or_changed_roots_block_auto_launch(self):
        for roots in ({}, {10: (1, 5, ("Other", "Family!Main"))},
                      {10: (1, 5, ("Pkg", "Family!Unknown"))},
                      {10: (1, 5, ("Pkg", "Family!Helper"))},
                      {**self.rows, 12: (1, 7, ("Pkg", "Family!Helper"))}):
            with mock.patch.object(store, "_snapshot", return_value=roots), \
                    self.assertRaisesRegex(daily.UpgradeError, "--no-reopen"):
                store.target(self.path, self.dual)
        for later in ({}, {**self.rows, 11: (10, 7, None)}, {**self.rows, 11: (12, 6, None)},
                      {**self.rows, 12: (10, 7, None)}, PermissionError()):
            with mock.patch.object(store, "_snapshot", side_effect=[self.rows, later]), \
                    self.assertRaisesRegex(daily.UpgradeError, "--no-reopen"):
                store.target(self.path, self.dual)

    def test_raw_inventory_requires_readable_candidates_and_stable_parents(self):
        def row(pid, parent, path="Desktop.exe"):
            return {"pid": pid, "ppid": parent, "exe_name": "Desktop.exe", "executable": path}

        with mock.patch.object(store.inventory, "_windows_kernel32"), \
                mock.patch.object(store.inventory, "_enumerate_windows") as read, \
                mock.patch.object(store, "_identity", side_effect=lambda api, pid, path, root:
                                  (pid, ("Pkg", "Family!Main") if root else None)):
            read.return_value = {"rows": [row(10, 1), row(11, 10), row(12, 1, "Other/Desktop.exe")]}
            self.assertEqual(store._snapshot(self.path), {10: (1, 10, ("Pkg", "Family!Main")), 11: (10, 11, None)})
            for rows in ([row(10, 1), row(11, 10, None)], [row(10, 11), row(11, 10)],
                         [row(10, 11), row(11, 1)]):
                read.return_value = {"rows": rows}
                with self.assertRaises(daily.UpgradeError):
                    store._snapshot(self.path)

    def test_process_handle_is_closed_on_image_mismatch_and_api_failure(self):
        api = mock.Mock()
        api.OpenProcess.return_value = 33
        api.QueryFullProcessImageNameW.return_value = 0
        with self.assertRaises(daily.UpgradeError):
            store._identity(api, 10, self.path, True)
        api.CloseHandle.assert_called_once_with(33)
        api.GetApplicationUserModelId.assert_not_called()
        with self.assertRaises(daily.UpgradeError):
            store._process_string(mock.Mock(return_value=5), 33)
