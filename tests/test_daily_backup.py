"""Private data backup tests. Every input is synthetic and disposable."""
from __future__ import annotations

import os
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

from tools.validation import daily_backup as backup


class DailyBackup(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.home = Path(temp.name).resolve()
        self.data = self.home / "plugins" / "data" / backup.DATA_NAME
        self.output = self.home / "private"
        self.output.mkdir(mode=0o700)
        (self.data / "empty").mkdir(parents=True)
        self.state = self.data / "名字 1.json"
        self.state.write_bytes(b"private data")
        if os.name == "nt":
            # DACL enforcement has separate native tests. This seam only
            # permits the unique temporary output owned by this fixture.
            patch = mock.patch.object(backup.base, "_private_directory",
                                      lambda path: self.assertEqual(path, self.output))
            patch.start()
            self.addCleanup(patch.stop)

    def save(self):
        record = backup.capture(self.data, self.output, "c" * 64)
        self.assertFalse((self.output / record["archive"]).with_suffix(".json").exists())
        backup.confirm(self.data, self.output, record)
        return record

    def test_content_and_empty_directory_readback_private_receipt_no_overwrite(self):
        self.assertEqual(backup.source(self.home, None), self.data)
        (self.output / "guard-data-1.zip").write_bytes(b"interrupted")
        first = self.save()
        self.assertEqual(first["archive"], "guard-data-2.zip")
        self.assertEqual(first["files"], 1)
        self.assertEqual(first["bytes"], 12)
        self.assertNotIn(self.state.name, str(first))
        self.assertEqual(backup.base._read_json(self.output / "guard-data-2.json"), first)
        with zipfile.ZipFile(self.output / first["archive"]) as archive:
            self.assertEqual(archive.read(self.state.name), self.state.read_bytes())
            self.assertIn("empty/", archive.namelist())
        self.assertEqual(self.save()["tree_sha256"], first["tree_sha256"])
        self.assertEqual((self.output / "guard-data-1.zip").read_bytes(), b"interrupted")
        if os.name != "nt":
            for path in self.output.glob("guard-data-2.*"):
                self.assertEqual(path.stat().st_mode & 0o777, 0o600)

    def test_forbidden_roots_credentials_and_transactions(self):
        with self.assertRaises(backup.base.UpgradeError):
            backup.source(self.home, str(self.home))
        with self.assertRaises(backup.base.UpgradeError):
            backup.source(self.home, str(self.data / ".." / backup.DATA_NAME))
        for name in ("Auth.json", "credentials.yml", ".env.prod", "prompt-transaction.json"):
            with self.subTest(name=name):
                (self.data / name).write_bytes(b"do not export")
                with self.assertRaises(backup.base.UpgradeError):
                    self.save()
                (self.data / name).unlink()
        self.assertFalse(list(self.output.glob("*.json")))

    def test_hardlink_refused(self):
        os.link(self.state, self.data / "alias")
        with self.assertRaises(backup.base.UpgradeError):
            self.save()
        self.assertFalse(list(self.output.iterdir()))

    @unittest.skipIf(os.name == "nt", "POSIX filesystem")
    def test_link_special_file_and_shared_output_refused(self):
        for kind in ("symlink", "fifo", "directory"):
            item = self.data / kind
            if kind == "fifo":
                os.mkfifo(item)
            else:
                item.symlink_to(self.output if kind == "directory" else self.state)
            with self.assertRaises(backup.base.UpgradeError):
                self.save()
            item.unlink()
        self.output.chmod(0o755)
        with self.assertRaises(backup.base.UpgradeError):
            self.save()
        self.assertFalse(list(self.output.iterdir()))

    def test_changed_state_corrupt_backup_and_insufficient_space(self):
        original = backup._readback

        def change(stream, rows):
            original(stream, rows)
            self.state.write_bytes(b"modified now")

        with mock.patch.object(backup, "_readback", change), self.assertRaisesRegex(
                backup.base.UpgradeError, "changed since backup"):
            self.save()
        self.assertFalse(list(self.output.glob("*.json")))
        record = self.save()
        (self.output / record["archive"]).write_bytes(b"tamper")
        with self.assertRaisesRegex(backup.base.UpgradeError, "backup changed"):
            backup.require_unchanged(self.data, self.output, record)
        with mock.patch.object(backup.shutil, "disk_usage", return_value=mock.Mock(free=0)), \
                self.assertRaisesRegex(backup.base.UpgradeError, "insufficient space"):
            self.save()
