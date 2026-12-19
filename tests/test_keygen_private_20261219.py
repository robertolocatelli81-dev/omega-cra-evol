# SPDX-License-Identifier: AGPL-3.0-or-later
"""keygen (0.15.0): the seed file is private on every system — 0600 on POSIX, on Windows an access list of this user
only from its birth (os.open's mode there sets only the read-only attribute: the file kept the folder's inherited list) —
an existing path is refused untouched, and no temporary file stays, also where there are no hard links (POSIX: the
exclusive create of 0.14.0; Windows: not written). Where the file cannot be private (FAT, exFAT on Windows; a mode not
kept on POSIX; on macOS access-list entries inherited from the folder) nothing is written unless asked."""
import contextlib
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
        if os.name == "nt":
            sys.stderr.write("the seed file's access list read with icacls on Windows ... ")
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

    @unittest.skipIf(os.name == "nt", "POSIX: on a Windows volume with access lists a path without hard links is refused (the test below)")
    def test_without_hard_links_the_exclusive_create(self):
        """9p, FAT, some shares: os.link raises; the key is written by the exclusive create (0600), nothing else stays;
        also under a umask that leaves the temporary file unreadable, and an existing path is still refused untouched"""
        for umask in (None, 0o400):
            with tempfile.TemporaryDirectory() as d:
                p = os.path.join(d, "k.seed")
                old = os.umask(umask) if umask is not None else None
                try:
                    with mock.patch.object(os, "link", side_effect=PermissionError(1, "Operation not permitted")):
                        r = signing.keygen(p)
                    self.assert_private(p)
                finally:
                    if old is not None:
                        os.umask(old)
                os.chmod(p, 0o600)
                self.assertEqual(signing.load_key(p)[1], r["public_key_hex"])
                self.assertEqual(os.listdir(d), ["k.seed"])
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "k.seed")
            with open(p, "w") as f:
                f.write("first")
            # a system whose link answers "no hard links" before it looks at the name
            with mock.patch.object(os, "link", side_effect=PermissionError(1, "Operation not permitted")), \
                    self.assertRaises(FileExistsError):
                signing.keygen(p)
            with open(p) as f:
                self.assertEqual(f.read(), "first")
            self.assertEqual(os.listdir(d), ["k.seed"])

    def test_windows_without_hard_links_nothing_is_written(self):
        """on Windows there is no fall back to a file with the folder's inherited list: the path is not written. On the
        other systems the same code runs with os.name "nt" and the core's access-list call recorded"""
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "k.seed")
            with self.as_windows(d), mock.patch.object(os, "link", side_effect=PermissionError(13, "Access is denied")), \
                    self.assertRaises(signing.OutputNotWritten) as e:
                signing.keygen(p)
            self.assertIn("Access is denied", str(e.exception))
            self.assertEqual(os.listdir(d), [])

    def test_windows_volume_without_access_lists_the_exclusive_create(self):
        """FAT, exFAT (the volume the CI fills is FAT): no access lists there, none inherited to lose; the exclusive create
        of 0.14.0, and no access-list call"""
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "k.seed")
            asked = []
            with self.as_windows(d), mock.patch.object(signing, "_volume_keeps_acls", lambda folder: asked.append(folder)), \
                    mock.patch.object(os, "link", side_effect=AssertionError("no link on such a volume")):
                r = signing.keygen(p, allow_not_private=True)
            self.assertEqual(asked, [d])                 # the folder the file is made in, not the path of the file
            self.assertEqual(self.calls, [])
            self.assertEqual(signing.load_key(p)[1], r["public_key_hex"])
            self.assertEqual(os.listdir(d), ["k.seed"])

    def test_windows_volume_without_access_lists_is_refused(self):
        """fails on 1ca7306: there the seed was written on FAT/exFAT, readable by whoever reads the volume. Now refused
        before any write, unless asked"""
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "k.seed")
            with self.as_windows(d), mock.patch.object(signing, "_volume_keeps_acls", lambda folder: False), \
                    mock.patch.object(os, "open", side_effect=AssertionError("nothing is opened")), \
                    self.assertRaises(signing.SeedNotPrivate) as e:
                signing.keygen(p)
            self.assertIn("--allow-not-private", str(e.exception))
            self.assertEqual(self.calls, [])
            self.assertEqual(os.listdir(d), [])

    @unittest.skipIf(os.name == "nt", "the mode of a POSIX volume that ignores it (vfat): on Windows the access list is read")
    def test_posix_volume_that_ignores_the_mode_is_refused(self):
        """vfat: the mode comes from the mount (fmask), 0600 is not kept. The file as the system reports it is read (a
        group-readable seed is refused too), in each way it is made: the core's private file, the exclusive create when
        there are no hard links; nothing stays, no descriptor stays open; with allow_not_private the seed is written"""
        real_fstat, real_open, real_cp = os.fstat, os.open, signing.create_private
        for where in ("core", "exclusive", "exclusive-only"):
            with tempfile.TemporaryDirectory() as d:
                p = os.path.join(d, "k.seed")
                marked, fds = set(), []

                def opened(path, *a, **k):
                    fd = real_open(path, *a, **k)
                    if path == p:
                        marked.add(fd)
                    return fd

                def made(*a, **k):
                    fd, tmp = real_cp(*a, **k)
                    fds.append(fd)
                    if where != "exclusive-only":
                        marked.add(fd)
                    return fd, tmp

                def vfat(fd):
                    r = real_fstat(fd)
                    return os.stat_result((r.st_mode | 0o040,) + tuple(r)[1:]) if fd in marked else r
                with contextlib.ExitStack() as st:
                    st.enter_context(mock.patch.object(os, "fstat", vfat))
                    st.enter_context(mock.patch.object(os, "open", opened))
                    st.enter_context(mock.patch.object(signing, "create_private", made))
                    if where != "core":
                        st.enter_context(mock.patch.object(os, "link", side_effect=PermissionError(1, "Operation not permitted")))
                    with self.assertRaises(signing.SeedNotPrivate, msg=where) as e:
                        signing.keygen(p)
                    self.assertIn("mode 640", str(e.exception))
                    self.assertEqual(os.listdir(d), [], where)
                    for fd in fds:
                        with self.assertRaises(OSError, msg=where):      # closed, not left to the garbage collector
                            real_fstat(fd)
                    marked.clear()
                    r = signing.keygen(p, allow_not_private=True)
                self.assertEqual(signing.load_key(p)[1], r["public_key_hex"])
                self.assertEqual(os.listdir(d), ["k.seed"])

    @unittest.skipIf(os.name == "nt", "POSIX: on Windows the access list is the core's own")
    def test_macos_inherited_access_list_is_refused(self):
        """fails on 331cd60: on macOS a folder entry marked file_inherit is copied to the new file and evaluated before
        its mode; 0600 alone was taken as private. Simulated here (darwin, a list with entries); read for real below"""
        for where in ("core", "exclusive"):
            with tempfile.TemporaryDirectory() as d:
                p = os.path.join(d, "k.seed")
                with contextlib.ExitStack() as st:
                    st.enter_context(mock.patch.object(sys, "platform", "darwin"))
                    st.enter_context(mock.patch.object(signing, "_acl_has_entries", lambda fd: True))
                    if where == "exclusive":
                        st.enter_context(mock.patch.object(os, "link", side_effect=PermissionError(1, "Operation not permitted")))
                    with self.assertRaises(signing.SeedNotPrivate, msg=where) as e:
                        signing.keygen(p)
                    self.assertIn("chmod -N", str(e.exception))
                    self.assertEqual(os.listdir(d), [], where)
                    r = signing.keygen(p, allow_not_private=True)
                self.assertEqual(signing.load_key(p)[1], r["public_key_hex"])
            with tempfile.TemporaryDirectory() as d:      # positive control of the branch: no entries, written
                with mock.patch.object(sys, "platform", "darwin"), \
                        mock.patch.object(signing, "_acl_has_entries", lambda fd: False):
                    signing.keygen(os.path.join(d, "k.seed"))

    def test_macos_access_list_reader(self):
        """the libSystem calls with a stand-in: entries -> True, no list (ENOENT) -> False, any other failure -> True"""
        import ctypes
        import errno

        class F:
            def __init__(self, fn):
                self.fn = fn

            def __call__(self, *a):
                return self.fn(*a)

        def lib(acl, err, first):
            freed = []

            def get(fd, typ):
                assert typ == 0x100, typ
                if err is not None:
                    ctypes.set_errno(err)
                return acl

            class L:
                acl_get_fd_np = F(get)
                acl_get_entry = F(lambda a, i, p: 0 if (a, i) == (acl, 0) and first else -1)
                acl_free = F(freed.append)
            return L(), freed
        for acl, err, first, want in ((1234, 0, True, True), (1234, 0, False, False), (None, errno.ENOENT, False, False),
                                      (None, errno.EBADF, False, True), (None, 0, False, True),
                                      (None, None, False, True)):     # errno left as it was: not taken as "no list"
            lb, freed = lib(acl, err, first)
            ctypes.set_errno(errno.ENOENT)
            with mock.patch.object(ctypes, "CDLL", lambda *a, **k: lb):
                self.assertIs(signing._acl_has_entries(3), want, (acl, err, first))
            self.assertEqual(freed, [acl] if acl else [])

        def no_lib(*a, **k):
            raise OSError(2, "image not found")
        with mock.patch.object(ctypes, "CDLL", no_lib):
            self.assertIs(signing._acl_has_entries(3), True)

    @unittest.skipUnless(sys.platform == "darwin", "macOS: chmod +a")
    def test_macos_inherited_access_list_measured(self):
        """a folder with "everyone allow read,file_inherit": a file made there has the entry (positive control of the
        reader), one made elsewhere has none; keygen refuses there and leaves nothing"""
        with tempfile.TemporaryDirectory() as d, tempfile.TemporaryDirectory() as plain:
            subprocess.run(["/bin/chmod", "+a", "everyone allow read,file_inherit", d], check=True)
            for folder, want in ((d, True), (plain, False)):
                fd = os.open(os.path.join(folder, "ctl"), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                try:
                    self.assertIs(signing._acl_has_entries(fd), want, folder)
                finally:
                    os.close(fd)
                os.unlink(os.path.join(folder, "ctl"))
            with self.assertRaises(signing.SeedNotPrivate):
                signing.keygen(os.path.join(d, "k.seed"))
            self.assertEqual(os.listdir(d), [])
            r = signing.keygen(os.path.join(d, "k.seed"), allow_not_private=True)
            self.assertEqual(signing.load_key(os.path.join(d, "k.seed"))[1], r["public_key_hex"])

    def test_cli_allow_not_private(self):
        """the command line on every system: refused, exit 1, one line, nothing written; with the option the warning on
        stderr and the seed written (before, only the Windows FAT test reached the option)"""
        import io
        from omega_cra_evol import cli
        real = os.fstat

        def vfat(fd):
            r = real(fd)
            return os.stat_result((r.st_mode | 0o004,) + tuple(r)[1:])
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "k.seed")
            for opt, rc in (((), 1), (("--allow-not-private",), 0)):
                err = io.StringIO()
                with contextlib.ExitStack() as st:
                    if os.name == "nt":                 # a volume without access lists (FAT)
                        st.enter_context(mock.patch.object(signing, "_volume_keeps_acls", lambda folder: False))
                    else:                               # a volume that does not keep the mode (vfat)
                        st.enter_context(mock.patch.object(os, "fstat", vfat))
                    st.enter_context(contextlib.redirect_stderr(err))
                    st.enter_context(contextlib.redirect_stdout(io.StringIO()))
                    got = cli._main(["keygen", *opt, p])
                self.assertEqual((got, err.getvalue().count("\n")), (rc, 1), err.getvalue())
                self.assertEqual(os.path.exists(p), rc == 0)
                self.assertIn("--allow-not-private", err.getvalue())    # the refusal names the way out

    def test_windows_volume_without_access_lists_a_failed_write(self):
        """the exclusive create leaves nothing when the write fails, also when the file object cannot be made: the
        descriptor is closed first (Windows does not remove an open file: on 83bfe2c's parent the seed stayed there)"""
        for what in ("fdopen", "write"):
            with tempfile.TemporaryDirectory() as d:
                p = os.path.join(d, "k.seed")
                real, fds = os.fdopen, []

                def fails(fd, *a, **k):
                    fds.append(fd)
                    if what == "fdopen":
                        raise OSError(28, "No space left on device")
                    f = real(fd, *a, **k)
                    f.write = mock.Mock(side_effect=OSError(28, "No space left on device"))
                    return f
                with self.as_windows(d), mock.patch.object(signing, "_volume_keeps_acls", lambda folder: False), \
                        mock.patch.object(os, "fdopen", fails), self.assertRaises(signing.OutputNotWritten) as e:
                    signing.keygen(p, allow_not_private=True)
                self.assertIn("No space left", str(e.exception))
                self.assertEqual(len(fds), 1, what)
                with self.assertRaises(OSError, msg=what):       # closed: not left to the garbage collector
                    os.fstat(fds[0])
                self.assertEqual(os.listdir(d), [], what)

    def test_the_volume_flag_unknown_is_the_stricter_way(self):
        """when GetVolumeInformationW cannot be called (no kernel32 here) the answer is True: keygen keeps the private way"""
        if os.name == "nt":
            self.skipTest("Windows: the flag is read for real (test below)")
        self.assertIs(signing._volume_keeps_acls(tempfile.gettempdir()), True)

    def test_the_volume_flag_read_or_failed(self):
        """with a kernel32 stand-in: a call that fails (0) is True, the stricter way; the flag 0x8 decides otherwise"""
        import ctypes

        class K:
            def __init__(self, path_ok, info_ok, flags):
                self.a, self.seen = (path_ok, info_ok, flags), []

            def GetVolumePathNameW(self, name, root, size):
                self.seen.append(name)
                assert size == len(root) >= 261, size          # MAX_PATH + 1 at least
                root.value = "V:\\"
                return self.a[0]

            def GetVolumeInformationW(self, root, n1, n2, n3, n4, pflags, n5, n6):
                assert root.value == "V:\\", root.value          # the root the first call gave, not the folder
                ctypes.cast(pflags, ctypes.POINTER(ctypes.c_uint32))[0] = self.a[2]
                return self.a[1]
        for k, want in ((K(0, 1, 0), True), (K(1, 0, 0), True), (K(1, 1, 0x2), False), (K(1, 1, 0x8 | 0x2), True),
                        (K(1, 1, 0xffffffff ^ 0x8), False), (K(1, 1, 0x8), True)):
            with mock.patch.object(ctypes, "WinDLL", lambda *a, **kw: k, create=True):
                self.assertIs(signing._volume_keeps_acls("."), want, k.a)
            self.assertEqual(k.seen, [os.path.realpath(".")])   # a whole path: a relative one is answered with the boot volume

        def no_dll(*a, **kw):
            raise OSError(126, "The specified module could not be found")
        with mock.patch.object(ctypes, "WinDLL", no_dll, create=True):
            self.assertIs(signing._volume_keeps_acls("."), True)

    @unittest.skipUnless(hasattr(os, "symlink") and os.name != "nt", "a symbolic link made without a privilege")
    def test_the_volume_asked_is_the_one_behind_a_link(self):
        """the folder is resolved first (realpath): the volume is the one the files land on"""
        import ctypes
        seen = []

        class K:
            def GetVolumePathNameW(self, name, root, size):
                seen.append(name)
                return 0
        with tempfile.TemporaryDirectory() as d:
            os.mkdir(os.path.join(d, "real"))
            os.symlink(os.path.join(d, "real"), os.path.join(d, "link"))
            with mock.patch.object(ctypes, "WinDLL", lambda *a, **kw: K(), create=True):
                self.assertIs(signing._volume_keeps_acls(os.path.join(d, "link")), True)
            self.assertEqual(seen, [os.path.join(os.path.realpath(d), "real")])

    def test_the_volume_flag_measured_on_windows(self):
        """the temporary folder (NTFS) keeps access lists; the FAT volume the CI makes (CRA_FULL_DIR) does not: the
        positive control of the reader"""
        if os.name != "nt":
            self.skipTest("Windows only")
        self.assertIs(signing._volume_keeps_acls(tempfile.gettempdir()), True)
        full = os.environ.get("CRA_FULL_DIR")
        if not full:
            if os.environ.get("CI"):
                self.fail("CRA_FULL_DIR not set in CI: the FAT volume was not made")
            self.skipTest("no FAT volume named by CRA_FULL_DIR")
        self.assertIs(signing._volume_keeps_acls(full), False)

    def as_windows(self, d):
        """on Windows nothing; elsewhere os.name is "nt" and _owner_only records (what, existing names of d) in self.calls"""
        self.calls = []
        if os.name == "nt":
            return mock.patch.object(signing, "HEX64_RE", signing.HEX64_RE)   # a patch that changes nothing
        from omega_cra_evol._nucleo import files
        stack = contextlib.ExitStack()
        stack.enter_context(mock.patch.object(os, "name", "nt"))
        stack.enter_context(mock.patch.object(files, "_owner_only", lambda path, folder: self.calls.append(
            ("folder" if folder else "file", os.path.relpath(path, d).count(os.sep), sorted(os.listdir(path)) if folder else None))))
        return stack

    @unittest.skipIf(os.name == "nt", "the order of the calls, with Windows simulated: on Windows the list itself is read above")
    def test_windows_the_file_is_born_inside_a_private_folder(self):
        """the seed file is made inside a folder whose access list is already set (and empty then), never in `d` itself,
        where it would have d's inherited list until its own is set; nothing of it stays"""
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "k.seed")
            with self.as_windows(d):
                r = signing.keygen(p)
            self.assertEqual(self.calls, [("folder", 0, []), ("file", 1, None)])
            self.assertEqual(signing.load_key(p)[1], r["public_key_hex"])
            self.assertEqual(os.listdir(d), ["k.seed"])

    @unittest.skipIf(os.name == "nt" or not hasattr(os, "geteuid") or os.geteuid() == 0, "POSIX, not root: a symbolic link and a folder that cannot be written")
    def test_the_folder_is_the_one_the_system_resolves(self):
        """`link/../k` is a file of the folder above the link's target, not of the current folder (0.14.0 wrote it there;
        fails on 34f5c54: the temporary file was made in the folder abspath names, here one that cannot be written)"""
        with tempfile.TemporaryDirectory() as d:
            ro, deep = os.path.join(d, "ro"), os.path.join(d, "other", "deep")
            os.makedirs(deep)
            os.mkdir(ro)
            os.symlink(deep, os.path.join(ro, "link"))
            os.chmod(ro, 0o555)
            here = os.getcwd()
            os.chdir(ro)
            try:
                signing.keygen(os.path.join("link", os.pardir, "k.seed"))
            finally:
                os.chdir(here)
                os.chmod(ro, 0o755)
            self.assertEqual(sorted(os.listdir(os.path.join(d, "other"))), ["deep", "k.seed"])
            self.assert_private(os.path.join(d, "other", "k.seed"))

    @unittest.skipIf(os.name == "nt", "POSIX; the exclusive create of Windows is in test_windows_volume_without_access_lists_a_failed_write")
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
