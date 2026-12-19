# SPDX-License-Identifier: AGPL-3.0-or-later
"""keygen (0.15.0): the seed file is private on every system — 0600 on POSIX, on Windows an access list of this user
only (os.open's mode there sets only the read-only attribute: the file kept the folder's inherited list) — an existing
path is refused untouched, and no temporary file stays, also where there are no hard links."""
import os
import re
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from omega_cra_evol import signing  # noqa: E402

SYSDIR = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32")


def windows_aces(path):
    """the entries of the access list of `path` as icacls prints them, and this user's name (as the core's tests do)"""
    out = subprocess.run([os.path.join(SYSDIR, "icacls.exe"), path], capture_output=True).stdout.decode("utf-8", "replace")
    who = subprocess.run([os.path.join(SYSDIR, "whoami.exe")], capture_output=True).stdout.decode("utf-8", "replace").strip()
    return [x.strip() for x in out.replace(path, "", 1).splitlines() if re.search(r":\(", x)], who, out


def has_crypto():
    try:
        signing._ed()
        return True
    except Exception:  # noqa: BLE001
        return False


@unittest.skipUnless(has_crypto(), "cryptography not installed (configuration none): keygen needs it")
class KeygenPrivate(unittest.TestCase):
    def assert_private(self, path):
        if os.name != "nt":
            um = os.umask(0)
            os.umask(um)
            self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600 & ~um, path)
            return
        aces, who, out = windows_aces(path)
        self.assertEqual(len(aces), 1, out)
        name, _, rights = aces[0].partition(":")
        self.assertEqual((name.lower(), rights), (who.lower(), "(F)"), out)

    def test_the_seed_file_is_private(self):
        """fails on 2fca588 on Windows: the seed file had the folder's inherited access list"""
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "k.seed")
            r = signing.keygen(p)
            self.assert_private(p)
            self.assertEqual(signing.load_key(p)[1], r["public_key_hex"])
            self.assertEqual(os.listdir(d), ["k.seed"])

    def test_windows_measure_positive_control(self):
        """the measure above can fail: a file made as 0.14 made it (os.open with 0600) keeps more than one entry"""
        if os.name != "nt":
            self.skipTest("Windows only: on POSIX the mode is the measure")
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "old.seed")
            os.close(os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
            aces, _, out = windows_aces(p)
            self.assertGreater(len(aces), 1, out)

    def test_an_existing_path_is_refused_untouched(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "k.seed")
            with open(p, "w") as f:
                f.write("first")
            with self.assertRaises(FileExistsError):
                signing.keygen(p)
            with open(p) as f:
                self.assertEqual(f.read(), "first")
            self.assertEqual(os.listdir(d), ["k.seed"])

    def test_the_path_taken_between_check_and_link_is_refused(self):
        """os.link refuses a path that appeared after the check, and the temporary file goes"""
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "k.seed")
            real = os.link

            def racer(src, dst):
                with open(dst, "w") as f:
                    f.write("other")
                return real(src, dst)
            with mock.patch.object(os, "link", racer), self.assertRaises(FileExistsError):
                signing.keygen(p)
            with open(p) as f:
                self.assertEqual(f.read(), "other")
            self.assertEqual(os.listdir(d), ["k.seed"])

    def test_without_hard_links_the_exclusive_create(self):
        """9p, FAT, some shares: os.link raises; the key is written by the exclusive create, nothing else stays"""
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "k.seed")
            with mock.patch.object(os, "link", side_effect=PermissionError(1, "Operation not permitted")):
                r = signing.keygen(p)
            self.assertEqual(signing.load_key(p)[1], r["public_key_hex"])
            if os.name != "nt":
                self.assert_private(p)
            self.assertEqual(os.listdir(d), ["k.seed"])

    def test_without_hard_links_a_failed_write_leaves_nothing(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "k.seed")
            real, calls = os.fdopen, []

            def second_fails(*a, **k):
                calls.append(a)
                if len(calls) == 2:
                    raise OSError(28, "No space left on device")
                return real(*a, **k)
            with mock.patch.object(os, "link", side_effect=PermissionError(1, "Operation not permitted")), \
                    mock.patch.object(os, "fdopen", second_fails), self.assertRaises(signing.OutputNotWritten):
                signing.keygen(p)
            self.assertEqual(len(calls), 2)
            self.assertEqual(os.listdir(d), [])

    def test_a_failed_write_leaves_nothing(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "k.seed")
            with mock.patch.object(os, "fsync", side_effect=OSError(28, "No space left on device")), \
                    self.assertRaises(signing.OutputNotWritten):
                signing.keygen(p)
            self.assertEqual(os.listdir(d), [])

    def test_a_missing_folder_is_not_written(self):
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(signing.OutputNotWritten):
                signing.keygen(os.path.join(d, "no", "k.seed"))
            self.assertEqual(os.listdir(d), [])


if __name__ == "__main__":
    unittest.main()
