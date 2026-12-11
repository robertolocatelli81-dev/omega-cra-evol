# SPDX-License-Identifier: AGPL-3.0-or-later
"""spec/TIME_ANCHOR.md §5 step 8 (0.15.0): the order of the pinned certificates decides nothing, and no link of the TSA
chain is signed with MD5 or SHA-1. Every case in both forms of `sid`. Positive control, measured on 0.14.0: a valid token
was refused when another CA of the same name came first, and a TSA certificate signed with MD5 was accepted."""
import base64
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from itertools import permutations
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)
import test_time_anchor_key_id_20261117 as K  # noqa: E402
from omega_cra_evol import time_anchor as TA  # noqa: E402
from omega_cra_evol.longterm import LongTermEvidence, Signer  # noqa: E402

NO_AKI = "[ no_aki ]\nextendedKeyUsage = critical,timeStamping\nbasicConstraints = CA:FALSE\nsubjectKeyIdentifier = hash\nauthorityKeyIdentifier = none\n"


@K.NEEDS
class PinsAndDigests(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.td, ignore_errors=True)

    def lab(self, ext="v3_tsa", md="sha256", root_md="sha256", intermediate=None, bits=2048):
        """a lab whose CA is always /CN=x-ca, with an RSA key (ECDSA has no MD5 identifier); `md` signs the TSA certificate,
        `root_md` the CA certificate: by itself, or by the lab `intermediate`"""
        lab = K.Lab(tempfile.mkdtemp(dir=self.td), "x")
        j = lab.j
        with open(j("ext.cnf"), "a") as f:
            f.write(NO_AKI)
        K._run("openssl", "req", "-newkey", f"rsa:{bits}", "-nodes", "-keyout", j("ca.key"), "-out", j("ca.csr"), "-subj",
               "/CN=x-ca" if intermediate is None else "/CN=x-sub", "-config", j("req.cnf"))
        by = ("-signkey", j("ca.key")) if intermediate is None else ("-CA", intermediate.ca, "-CAkey", intermediate.j("ca.key"))
        K._run("openssl", "x509", "-req", "-in", j("ca.csr"), *by, "-set_serial", "5", f"-{root_md}", "-days", "2",
               "-extfile", j("ext.cnf"), "-extensions", "v3_ca", "-out", j("ca.crt"))
        K._run("openssl", "x509", "-req", "-in", j("tsa.csr"), "-CA", j("ca.crt"), "-CAkey", j("ca.key"), "-set_serial", "7",
               f"-{md}", "-days", "2", "-extfile", j("ext.cnf"), "-extensions", ext, "-out", j("tsa.crt"))
        return lab

    def records(self, lab):
        """one chain of one record for each form of `sid`"""
        for key_id in (False, True):
            lte, s = LongTermEvidence(K.D), Signer("test-keyid")
            tok = lab.token(lte.anchor_imprint(s, tsa_hash="sha256"))
            lte.seal(s, None, ts_source="rfc3161", token_b64=base64.b64encode(lab.resign(tok) if key_id else tok).decode())
            yield key_id, lte

    def check(self, lab, pins, want):
        for key_id, lte in self.records(lab):
            for order in permutations(pins):
                fn = TA.make_timestamp_trust_fn(lte, list(order))
                self.assertEqual((fn(lte.records[0]), fn.log[-1]["reason"]),
                                 (want, None if want else "not_issued_by_pinned_tsa"), (key_id, order, fn.log))

    def test_every_order_of_pins_of_one_name(self):
        for ext in ("v3_tsa", "no_aki"):
            a, b, c = (self.lab(ext) for _ in range(3))
            self.check(a, [a.ca, b.ca, c.ca], True)
            self.check(a, [b.ca, c.ca], False)                            # the CA not pinned: refused as before
            self.check(a, [a.j("tsa.crt"), b.ca], True)                  # the TSA certificate and a stranger

    def test_pins_with_crlf(self):
        """a PEM file saved on Windows: its two CAs of one name are tried one by one too"""
        a, b = self.lab("no_aki"), self.lab("no_aki")
        pem = []
        for x in (a, b):
            with open(x.ca, "rb") as f:
                pem.append(f.read().replace(b"\r\n", b"\n").replace(b"\n", b"\r\n"))
        for pins in (pem[0] + pem[1], pem[1] + pem[0]):
            self.check(a, [pins], True)

    def test_level_1_and_not_2(self):
        """spec §5 step 8: level 1 refuses MD5 and SHA-1 and still takes an intermediate with a 1024-bit RSA key"""
        root = self.lab()
        self.check(self.lab(intermediate=root, bits=1024), [root.ca], True)

    def test_both_the_exit_code_and_the_words(self):
        """`ts -verify` is an answer of yes only with exit 0 and its line Verification: OK"""
        lab = self.lab()
        _, lte = next(self.records(lab))
        real = subprocess.run
        for code, out, want in ((0, b"Verification: OK\n", True), (0, b"Verification: FAILED\n", False), (1, b"Verification: OK\n", False)):
            def run(argv, *a, **k):
                return subprocess.CompletedProcess(argv, code, stdout=out, stderr=b"") if argv[1:2] == ["ts"] else real(argv, *a, **k)
            with mock.patch.object(TA.subprocess, "run", run):
                self.assertIs(TA.make_timestamp_trust_fn(lte, [lab.ca])(lte.records[0]), want)

    def test_md5_and_sha1_links(self):
        for md in ("md5", "sha1"):
            lab = self.lab(md=md)
            self.check(lab, [lab.ca], False)
            root = self.lab()
            self.check(self.lab(root_md=md, intermediate=root), [root.ca], False)      # an intermediate only the token carries
            lab = self.lab(root_md=md)
            self.check(lab, [lab.ca], True)                              # the pinned root's signature on itself is no link
        root = self.lab()
        self.check(self.lab(intermediate=root), [root.ca], True)         # control: the same chain with SHA-256

    def test_a_certificate_the_pins_reject_stays_rejected(self):
        """a TRUSTED CERTIFICATE block with -addreject, or a block openssl cannot load, beside two certificates: no pin is
        tried alone. Positive control, measured on 0c738ad: attested"""
        root, other = self.lab(), self.lab()
        lab = self.lab(intermediate=root)                                # the token carries the intermediate
        K._run("openssl", "x509", "-in", lab.ca, "-addreject", "anyExtendedKeyUsage", "-trustout", "-out", lab.j("no.crt"))
        pem = []
        for p in (root.ca, other.ca, lab.j("no.crt")):
            with open(p, "rb") as f:
                pem.append(f.read())
        good, no = pem[0] + pem[1], pem[2]
        self.check(lab, [good], True)
        for pins in (no + good, good + no, good + b"-----BEGIN X509 CRL-----\n!!!!\n-----END X509 CRL-----\n"):
            self.check(lab, [pins], False)
        # shaped as a certificate and not one for openssl; a certificate whose BEGIN line openssl does not see. Measured
        # on 0.14.0: refused; on 11b0fde: attested
        for pins in (good + b"-----BEGIN CERTIFICATE-----\nMAcwADAAAwEA\n-----END CERTIFICATE-----\n", b"# " + good):
            self.check(lab, [pins], False)

    def test_openssl_1_1_1_gives_no_verdict(self):
        """as OpenSSL 1.1.1w, which accepts SHA-1 at -auth_level 1: no verdict on a valid token"""
        real = subprocess.run

        def old(argv, *a, **k):
            if "-propquery" in argv:
                return subprocess.CompletedProcess(argv, 1, stdout=b"", stderr=b"ts: Unrecognized flag propquery\n")
            return real(argv, *a, **k)
        lab = self.lab()
        _, lte = next(self.records(lab))
        with mock.patch.object(TA.subprocess, "run", old), self.assertRaises(TA.TimeAnchorNotRun):
            TA.make_timestamp_trust_fn(lte, [lab.ca])(lte.records[0])

    def test_an_openssl_without_the_option_gives_no_verdict(self):
        """`ts -verify` too (LibreSSL, the openssl of macOS): until 0.14.0 a refusal"""
        # LibreSSL (apps.c), OpenSSL 3 and 4, OpenSSL 1.1.1w (two forms, by command)
        for err in ("unknown option '-auth_level'", "ts: Unknown option: -auth_level", "verify: Option unknown option -no-CAstore",
                    "ts: Unrecognized flag propquery"):
            p = mock.Mock(returncode=1, stdout=b"Verification: FAILED\n", stderr=err.encode() + b"\n")
            with mock.patch.object(TA.subprocess, "run", return_value=p), self.assertRaises(TA.TimeAnchorNotRun):
                TA._openssl(["ts", "-verify"], 5)
            p.stderr = b"Status info: " + p.stderr                       # the same words inside a token's text: an answer
            with mock.patch.object(TA.subprocess, "run", return_value=p):
                self.assertEqual(TA._openssl(["ts", "-verify"], 5).returncode, 1)

    def test_an_openssl_that_checks_nothing_gives_no_verdict(self):
        """exit 0 without a word, as LibreSSL 4.4.1 on a configuration of OpenSSL 3; its usage text; a configuration or a
        library openssl cannot load. Until 0.14.0 a refusal, or a FileNotFoundError when the exit was 0"""
        real = subprocess.run
        lab = self.lab()
        for _, lte in self.records(lab):
            fn = TA.make_timestamp_trust_fn(lte, [lab.ca])
            self.assertIs(fn(lte.records[0]), True)                                    # control
            for code, err in ((0, b""), (0, b"Error configuring OpenSSL\n1:error\n"), (1, b"usage: verify [-CAfile file]\n"),
                              (1, b"WARNING: can't open config file: /x\nusage:\n")):
                for only in ("cms", "ts", "verify", None):
                    ran = []

                    def run(argv, *a, **k):
                        if only not in (None, argv[1]):
                            return real(argv, *a, **k)
                        ran.append(argv)
                        return subprocess.CompletedProcess(argv, code, stdout=b"", stderr=err)
                    with self.subTest(code=code, err=err, only=only), mock.patch.object(TA.subprocess, "run", run):
                        try:
                            self.assertIs(fn(lte.records[0]), True)
                            self.assertEqual(ran, [])                                  # this form of `sid` does not use the command
                        except TA.TimeAnchorNotRun:
                            self.assertTrue(ran)
        if os.name != "nt":
            self.assertIn("exit 127", TA._no_verdict(["ts", "-verify"], 127, b"", b"error while loading shared libraries"))

    def test_no_verdict_case_by_case(self):
        """a refusal keeps being one; what checked nothing is none, also for `cms` and `verify` that end with an exit of refusal"""
        conf, so = b"Error configuring OpenSSL\n1:error\n", b"ERROR: ld.so: object 'x' cannot be preloaded: ignored.\n"
        for args, code, out, err, none in (
                (["cms", "-verify"], 1, b"", conf, True), (["verify"], 2, b"", b"x: " + conf, False),
                (["cms", "-verify"], 4, b"", b"CMS Verification failure\n", False), (["verify"], 2, b"", b"error a.pem: verification failed\n", False),
                (["cms", "-verify"], 126, b"", b"", os.name != "nt"), (["verify"], 127, b"", b"", os.name != "nt"),
                (["verify"], 1, b"", so + b"usage: verify\n", True), (["verify"], 0, b"a.pem: OK\n", b"unknown option -x\n", False),
                (["verify"], 0, b"a.pem: OK\r\n", b"", False), (["verify"], 0, b"", b"a.pem: OK\n", True),
                (["cms", "-verify"], 0, b"", b"CMS Verification successful\n", False), (["cms", "-verify"], 0, b"", b"", True),
                (["ts", "-verify"], 1, b"", b"Verification: FAILED\n", False), (["ts", "-verify"], 1, b"", b"no config\n", True)):
            with self.subTest(args=args, code=code, out=out, err=err):
                self.assertEqual(TA._no_verdict(args, code, out, err) is not None, none)
        with mock.patch.object(TA.os, "name", "nt"):
            self.assertIsNone(TA._no_verdict(["verify"], 127, b"", b""))

    def test_an_openssl_that_crashes_gives_no_verdict(self):
        for code, system, crash in ((-11, "posix", True), (0xC0000005, "nt", True), (0xC0000005, "posix", False), (1, "nt", False)):
            p = mock.Mock(returncode=code, stdout=b"Verification: FAILED\n", stderr=b"")
            with mock.patch.object(TA.shutil, "which", return_value="openssl"), mock.patch.object(TA.subprocess, "run", return_value=p), \
                    mock.patch.object(TA.os, "name", system):
                if crash:
                    self.assertRaises(TA.TimeAnchorNotRun, TA._openssl, ["ts", "-verify"], 5)
                else:
                    self.assertEqual(TA._openssl(["ts", "-verify"], 5).returncode, code)


if __name__ == "__main__":
    unittest.main()
