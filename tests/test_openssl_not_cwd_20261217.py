"""openssl is never taken from the current folder (time_anchor._openssl_exe, 0.15.0): on Windows shutil.which looks in
the current folder before PATH, and on every system an empty PATH entry is the current folder."""
import os
import stat
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from omega_cra_evol import time_anchor as T  # noqa: E402


def _exe(path: str) -> None:
    with open(path, "w", encoding="utf-8") as f:
        f.write("#!/bin/sh\nexit 0\n")
    os.chmod(path, os.stat(path).st_mode | stat.S_IXUSR)


class TestOpensslNotFromTheCurrentFolder(unittest.TestCase):
    @unittest.skipIf(os.name == "nt", "an empty PATH entry and a shell script: POSIX")
    def test_an_empty_path_entry_does_not_bring_the_current_folder(self):
        with tempfile.TemporaryDirectory() as cwd, tempfile.TemporaryDirectory() as good:
            _exe(os.path.join(cwd, "openssl")); _exe(os.path.join(good, "openssl"))
            here = os.getcwd()
            os.chdir(cwd)
            try:
                with mock.patch.dict(os.environ, {"PATH": os.pathsep + good}):
                    self.assertEqual(T._openssl_exe(), os.path.join(good, "openssl"))
                with mock.patch.dict(os.environ, {"PATH": os.pathsep}):
                    self.assertIsNone(T._openssl_exe())          # only the planted one: none, not that one
                # among the absolute folders: a folder named openssl and a file that cannot be executed are passed over
                with tempfile.TemporaryDirectory() as a, tempfile.TemporaryDirectory() as b:
                    os.mkdir(os.path.join(a, "openssl"))
                    with open(os.path.join(b, "openssl"), "w", encoding="utf-8") as f:
                        f.write("not a program\n")
                    os.chmod(os.path.join(b, "openssl"), 0o644)
                    with mock.patch.dict(os.environ, {"PATH": os.pathsep.join(("", a, b, good))}):
                        self.assertEqual(T._openssl_exe(), os.path.join(good, "openssl"))
                    with mock.patch.dict(os.environ, {"PATH": os.pathsep.join(("", a, b))}):
                        self.assertIsNone(T._openssl_exe())
            finally:
                os.chdir(here)

    def test_windows_a_relative_answer_is_set_aside(self):
        real = "C:\\bin" + os.sep + "openssl.EXE"   # os.path.join of this system on "C:\bin"
        with mock.patch.object(T.os, "name", "nt"), mock.patch.object(T.os, "pathsep", ";"), \
                mock.patch.object(T.shutil, "which", return_value=".\\openssl.EXE"), \
                mock.patch.dict(os.environ, {"PATH": ".;C:\\bin", "PATHEXT": ".EXE"}), \
                mock.patch.object(T.os.path, "isfile", lambda p: p == real), \
                mock.patch.object(T.os, "access", lambda p, m: p == real):
            self.assertEqual(T._openssl_exe(), real)
        with mock.patch.object(T.os, "name", "nt"), mock.patch.object(T.shutil, "which", return_value="openssl.EXE"), \
                mock.patch.dict(os.environ, {"PATH": "", "PATHEXT": ".EXE"}):
            self.assertIsNone(T._openssl_exe())
        # of a drive's current folder, of the current drive's root: not absolute; a drive with its root and a share are
        for answer, absolute in (("C:openssl.EXE", False), ("\\openssl.EXE", False), ("/bin/openssl.EXE", False), ("bin\\openssl.EXE", False),
                                 ("C:\\bin\\openssl.EXE", True), ("c:/bin/openssl.EXE", True), ("\\\\server\\share\\openssl.EXE", True)):
            with mock.patch.object(T.os, "name", "nt"), mock.patch.object(T.shutil, "which", return_value=answer), \
                    mock.patch.dict(os.environ, {"PATH": "", "PATHEXT": ".EXE"}):
                self.assertEqual(T._openssl_exe(), answer if absolute else None, answer)

    def test_openssl_runs_what_openssl_exe_returns(self):
        with mock.patch.object(T, "_openssl_exe", return_value=None), self.assertRaises(T.TimeAnchorNotRun):
            T._openssl(["version"], 5)


    def test_windows_a_batch_file_is_not_run(self):
        """Windows hands openssl.bat / openssl.cmd to cmd.exe, which reads the arguments by the rules of a shell: no verdict"""
        for exe, runs in (("C:\\bin\\openssl.BAT", False), ("C:\\bin\\openssl.cmd", False), ("C:\\bin\\openssl.EXE", True)):
            ran = []

            def run(argv, **k):
                ran.append(argv[0])
                return T.subprocess.CompletedProcess(argv, 0, b"Verification: OK\n", b"")
            with mock.patch.object(T.os, "name", "nt"), mock.patch.object(T, "_openssl_exe", return_value=exe), \
                    mock.patch.object(T.subprocess, "run", run):
                if runs:
                    self.assertEqual(T._openssl(["ts", "-verify"], 5).returncode, 0)
                else:
                    with self.assertRaises(T.TimeAnchorNotRun) as e:
                        T._openssl(["ts", "-verify"], 5)
                    self.assertIn("batch file", str(e.exception))
            self.assertEqual(ran, [exe] if runs else [])
        with mock.patch.object(T, "_openssl_exe", return_value="/opt/openssl.cmd"), \
                mock.patch.object(T.subprocess, "run", lambda argv, **k: T.subprocess.CompletedProcess(argv, 0, b"Verification: OK\n", b"")):
            if os.name != "nt":
                self.assertEqual(T._openssl(["ts", "-verify"], 5).returncode, 0)   # a name, not a batch file, on the other systems


if __name__ == "__main__":
    unittest.main()
