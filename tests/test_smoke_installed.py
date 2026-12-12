from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SMOKE = ROOT / "scripts" / "smoke_installed.py"
RUNTIME = ROOT / "scripts" / "context_guard.py"
# Router/protocol modules the installed runtime loads from its own scripts
# directory: cg_hook.py is the production hook entry (routed from
# run_context_guard.sh / run-context-guard.ps1) and imports
# cg_actions/cg_protocol/cg_codex_adapter at module level. Since Phase 3 the
# heavy core lazily loads the Stop protocol layer cg_stop3.py from its own
# scripts directory; 0.13 adds the lazily loaded response-delivery layer
# (cg_delivery.py) and the plainly imported authority/release layers
# (cg_authority.py, cg_release_adapter.py) behind the release-profile gate.
REQUIRED_MODULES = [
    ROOT / "scripts" / "cg_commentary.py",
    ROOT / "scripts" / "cg_instruction.py",
    ROOT / "scripts" / "cg_legacy_statement.py",
    ROOT / "scripts" / "cg_commit.py",
    ROOT / "scripts" / "cg_actions.py",
    ROOT / "scripts" / "cg_authority.py",
    ROOT / "scripts" / "cg_codex_adapter.py",
    ROOT / "scripts" / "cg_delivery.py",
    ROOT / "scripts" / "cg_hook.py",
    ROOT / "scripts" / "cg_protocol.py",
    ROOT / "scripts" / "cg_release_adapter.py",
    ROOT / "scripts" / "cg_stop3.py",
    ROOT / "scripts" / "cg_core_v2.py",
    ROOT / "scripts" / "cg_core_v2_schema.py",
    ROOT / "scripts" / "cg_codex_core_adapter.py",
]


class InstalledSmokeTests(unittest.TestCase):
    def test_installed_check_cannot_borrow_checkout_siblings(self) -> None:
        from scripts import smoke_installed as smoke

        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            scripts = root / "installed tree" / "scripts"
            scripts.mkdir(parents=True)
            work = root / "unrelated"
            work.mkdir()
            env = dict(os.environ, PYTHONPATH=str(work))
            runtime = scripts / "context_guard.py"
            runtime.write_text(
                "import cg_instruction\n"
                "SCHEMA_VERSION = 13\nPROOF_PROTOCOL_VERSION = '1.0.0'\n"
                "def validate_state_integrity(value):\n"
                "    if value.get('ok') is not True: raise ValueError('bad state')\n"
                "def execution_state_is_dormant(state): return True\n"
                "def parse_authorization_statement(text):\n"
                "    import cg_legacy_statement\n"
                "    return {'actions': [cg_legacy_statement.name]}\n",
                encoding="utf-8",
            )
            (work / "cg_instruction.py").write_text("source = 'other'\n", encoding="utf-8")
            (work / "cg_legacy_statement.py").write_text("name = 'tag'\n", encoding="utf-8")
            state = {"ok": True, "text": "检查🚀"}
            with self.assertRaises(RuntimeError):
                smoke.inspect_installed_state(runtime, state, env)
            (scripts / "cg_instruction.py").write_text("source = 'own'\n", encoding="utf-8")
            with self.assertRaises(RuntimeError):
                smoke.inspect_installed_state(runtime, state, env)
            layer = scripts / "cg_legacy_statement.py"
            layer.write_text("name = 'push'\n", encoding="utf-8")
            with self.assertRaises(RuntimeError):
                smoke.inspect_installed_state(runtime, state, env)
            layer.write_text("name = 'tag'\n", encoding="utf-8")
            self.assertEqual(smoke.inspect_installed_state(runtime, state, env), {
                "schema": 13, "proof_protocol": "1.0.0", "dormant": True,
            })
            with self.assertRaises(RuntimeError):
                smoke.inspect_installed_state(runtime, {"ok": False}, env)
            self.assertFalse(any(root.rglob("*.py[co]")))

    def test_smoke_failure_does_not_echo_arguments_or_child_output(self) -> None:
        from unittest import mock

        from scripts import smoke_installed as smoke

        marker = "SYNTHETIC_PRIVATE_DATA"
        failure = subprocess.CompletedProcess([], 2, stdout=marker, stderr=marker)
        with mock.patch.object(smoke.subprocess, "run", return_value=failure):
            with self.assertRaisesRegex(RuntimeError, "exit 2") as caught:
                smoke.run(["fixture", marker], environment={})
        self.assertNotIn(marker, str(caught.exception))

    def test_plugin_root_is_required_without_touching_old_cache(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            old = root / "home/plugins/cache/codex-context-guard/context-guard/0.15.1/control"
            old.parent.mkdir(parents=True)
            old.write_bytes(b"synthetic old cache sentinel")
            before = old.stat()
            environment = {"PATH":os.defpath,"HOME":str(root / "os-home"),
                           "USERPROFILE":str(root / "os-home"),"CODEX_HOME":str(root / "home")}
            environment.update({key:os.environ[key] for key in ("SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT") if key in os.environ})
            result = subprocess.run([sys.executable, "-B", str(SMOKE)], env=environment,
                                    text=True,capture_output=True,check=False)
            self.assertEqual(result.returncode, 2)
            self.assertIn("--plugin-root", result.stderr)
            self.assertIn("required", result.stderr)
            self.assertEqual(old.read_bytes(), b"synthetic old cache sentinel")
            self.assertEqual(old.stat().st_ino, before.st_ino)

    def test_smoke_does_not_write_bytecode_into_plugin_root(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            plugin_root = Path(temporary) / "plugin"
            scripts = plugin_root / "scripts"
            scripts.mkdir(parents=True)
            shutil.copy2(RUNTIME, scripts / RUNTIME.name)
            for module_path in REQUIRED_MODULES:
                if module_path.is_file():
                    shutil.copy2(module_path, scripts / module_path.name)
            assets = plugin_root / "assets"
            assets.mkdir()
            for name in ("core-intent-v2.json", "core-observation-v2.schema.json"):
                shutil.copy2(ROOT / "assets" / name, assets / name)

            environment = os.environ.copy()
            environment.pop("PYTHONDONTWRITEBYTECODE", None)
            result = subprocess.run(
                [
                    sys.executable,
                    str(SMOKE),
                    "--plugin-root",
                    str(plugin_root),
                ],
                text=True,
                capture_output=True,
                env=environment,
                timeout=30,
                check=False,
            )

            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn("SMOKE_PASS", result.stdout)
            self.assertFalse((scripts / "__pycache__").exists())
            self.assertFalse(any(plugin_root.rglob("*.py[co]")))


if __name__ == "__main__":
    unittest.main()
