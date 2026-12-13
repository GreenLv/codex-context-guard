"""Exercise the actual upgrade launchers with a harmless local Python oracle."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

TOOLS = Path(__file__).resolve().parents[1] / "tools" / "validation"


class DailyLaunchers(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.work = Path(temp.name).resolve() / "upgrade 计划's"
        self.work.mkdir()
        self.bin = self.work / "bin"
        self.bin.mkdir()
        for suffix in ("ps1", "sh"):
            shutil.copy2(TOOLS / f"run_daily_upgrade.{suffix}", self.work)
        (self.work / "daily_upgrade.py").write_text(
            "import json, os, sys\n"
            "with open('observed.jsonl', 'a', encoding='utf-8') as out:\n"
            "    print(json.dumps([sys.argv[1:], os.getcwd(), sys.flags.dont_write_bytecode]), file=out)\n"
            "print('oracle-error', file=sys.stderr)\n"
            "raise SystemExit(37)\n", encoding="utf-8")
        self.args = ["--plan", str(self.work / "计划 ' 1.json"), "--one-exit"]
        self.observed = self.work / "observed.jsonl"

    def check_oracle(self, result):
        self.assertEqual(result.returncode, 37, result.stderr)
        self.assertIn(b"oracle-error", result.stderr)
        self.assertNotIn(b"bad candidate", result.stderr)
        self.assertEqual([json.loads(row) for row in self.observed.read_text().splitlines()],
                         [[self.args, str(self.work), 1]])

    def posix(self, *prefix):
        return subprocess.run(["/bin/sh", "run_daily_upgrade.sh", *prefix, "daily", *self.args],
                              cwd=self.work, capture_output=True, timeout=30,
                              env={**os.environ, "PATH": str(self.bin) + ":/usr/bin:/bin"})

    @unittest.skipUnless(os.name == "posix", "POSIX launcher")
    def test_bad_versioned_candidate_is_skipped_even_with_sentinel(self):
        bad = self.bin / "python3.14"
        bad.write_text("#!/bin/sh\necho 'bad candidate' >&2\n"
                       "echo CG-PYTHON-3.10-RUNTIME-VERIFIED\nexit 73\n")
        bad.chmod(0o700)
        (self.bin / "python3.13").symlink_to(sys.executable)
        self.check_oracle(self.posix())

    @unittest.skipUnless(os.name == "posix", "POSIX launcher")
    def test_explicit_interpreter_never_falls_back(self):
        (self.bin / "python3.14").symlink_to(sys.executable)
        for path in ("relative", str(self.bin / "absent"), "/usr/bin/false"):
            self.assertEqual(self.posix("--python", path).returncode, 2)
            self.assertFalse(self.observed.exists())
        self.check_oracle(self.posix("--python", sys.executable))

    @unittest.skipUnless(os.name == "nt", "Windows PowerShell launcher")
    def test_both_shells_skip_broken_exe_and_preserve_native_exit(self):
        # whoami rejects Python flags with stderr. A venv redirector cannot
        # simply be copied, so keep the working executable on its real PATH.
        system = Path(os.environ["SYSTEMROOT"]) / "System32"
        shells = [system / "WindowsPowerShell/v1.0/powershell.exe"]
        if shutil.which("pwsh"):
            shells.append(Path(shutil.which("pwsh")))
        command = (
            "$ErrorActionPreference='Stop'; $PSNativeCommandUseErrorActionPreference=$true; "
            "$LASTEXITCODE = 0; [string[]]$pass = ConvertFrom-Json -InputObject $env:TEST_ARGS; "
            "& .\\run_daily_upgrade.ps1 -Target daily -Arguments $pass; exit $LASTEXITCODE")
        env = {**os.environ, "TEST_ARGS": json.dumps(self.args),
               "PATH": os.pathsep.join(map(str, [self.bin, Path(sys.executable).parent, system]))}
        for name in ("python3.14.exe", "python3.exe"):
            bad = self.bin / name
            shutil.copy2(system / "whoami.exe", bad)
            for shell in shells:
                with self.subTest(shell=shell, name=name):
                    self.observed.unlink(missing_ok=True)
                    result = subprocess.run([shell, "-NoProfile", "-NonInteractive", "-Command", command],
                                            cwd=self.work, env=env, capture_output=True, timeout=45)
                    self.check_oracle(result)
            bad.unlink()
