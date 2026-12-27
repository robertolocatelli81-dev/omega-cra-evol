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
from omega_cra_evol._nucleo.openssl import SIGNER_DIGESTS  # noqa: E402
from omega_cra_evol.longterm import LongTermEvidence, Signer  # noqa: E402

NO_AKI = "[ no_aki ]\nextendedKeyUsage = critical,timeStamping\nbasicConstraints = CA:FALSE\nsubjectKeyIdentifier = hash\nauthorityKeyIdentifier = none\n"


@K.NEEDS
def with_digest_oid(token_der, oid_value):
    """the token with `oid_value` as the digest of its first SignerInfo and of digestAlgorithms; nothing else changes"""
    def cat(els):
        return b"".join(K.der(t, v) for t, v in els)
    ci = TA._items(TA._one(token_der, 0x30))
    sd = TA._items(TA._one(ci[1][1], 0x30))
    si = TA._items(TA._items(sd[-1][1])[0][1])
    alg = K.der(0x06, oid_value) + cat(TA._items(si[2][1])[1:])
    si[2], sd[1] = (0x30, alg), (0x31, K.der(0x30, alg))
    sd[-1] = (0x31, K.der(0x30, cat(si)))
    return K.der(0x30, cat(ci[:1]) + K.der(0xA0, K.der(0x30, cat(sd))))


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
        """spec §5 step 8: the size of a key is judged by its rule 6 (0.17.0) and not by the level of openssl, which at 2
        refuses the RSA key of 1920 bits the rule admits. Up to 0.16.0 the intermediate of 1024 bits was taken"""
        root = self.lab()
        self.check(self.lab(intermediate=root, bits=1920), [root.ca], True)
        self.check(self.lab(intermediate=root, bits=1024), [root.ca], False)

    def test_both_the_exit_code_and_the_words(self):
        """`ts -verify` is an answer of yes only with exit 0 and its line Verification: OK"""
        lab = self.lab()
        _, lte = next(self.records(lab))
        real = subprocess.run
        for code, out, want in ((0, b"Verification: OK\n", True), (0, b"Verification: FAILED\n", False), (1, b"Verification: OK\n", False),
                                (0, b"Verification: OK then\n", False), (0, b"Verification: FAILED\nnot Verification: OK\n", False)):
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
                        if only not in (None, argv[1]) or argv[0].endswith("whoami.exe"):   # Windows: private_tmpdir's
                            return real(argv, *a, **k)
                        ran.append(argv)
                        return subprocess.CompletedProcess(argv, code, stdout=b"", stderr=err)
                    with self.subTest(code=code, err=err, only=only), mock.patch.object(TA.subprocess, "run", run):
                        try:
                            self.assertIs(fn(lte.records[0]), True)
                            self.assertEqual(ran, [])                                  # this form of `sid` does not use the command
                            self.assertNotIn(only, (None, "cms"))                       # `cms` runs for every form: replaced, no verdict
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
                (["ts", "-verify"], 1, b"", b"Verification: FAILED\n", False), (["ts", "-verify"], 1, b"", b"no config\n", True),
                (["ts", "-verify"], 1, b"", b"x Verification: FAILED\n", True), (["ts", "-verify"], 0, b"x Verification: OK\n", b"", True),
                (["ts", "-verify"], 0, b"a\nVerification: OK\n", b"", False),
                (["cms", "-verify"], 0, b"CMS Verification successful\n", b"", True)):
            with self.subTest(args=args, code=code, out=out, err=err):
                self.assertEqual(TA._no_verdict(args, code, out, err) is not None, none)
        with mock.patch.object(TA.os, "name", "nt"):
            self.assertIsNone(TA._no_verdict(["verify"], 127, b"", b""))

    def test_an_openssl_that_crashes_gives_no_verdict(self):
        for code, system, crash in ((-11, "posix", True), (0xC0000005, "nt", True), (0xC0000005, "posix", False), (1, "nt", False)):
            p = mock.Mock(returncode=code, stdout=b"Verification: FAILED\n", stderr=b"")
            with mock.patch.object(TA, "_openssl_exe", return_value="openssl"), mock.patch.object(TA.subprocess, "run", return_value=p), \
                    mock.patch.object(TA.os, "name", system):
                if crash:
                    self.assertRaises(TA.TimeAnchorNotRun, TA._openssl, ["ts", "-verify"], 5)
                else:
                    self.assertEqual(TA._openssl(["ts", "-verify"], 5).returncode, code)

    def test_pin_sets_put_a_pinned_signer_beside_each_pin(self):
        """each pin alone, with the signer certificate only when the caller pinned it: the token may not carry it"""
        a, b, s = b"\x30\x01a", b"\x30\x01b", b"\x30\x01s"
        self.assertEqual(list(TA._pin_sets(TA._pem(a) + TA._pem(b) + TA._pem(s), s)),
                         [TA._pem(a) + TA._pem(b) + TA._pem(s), TA._pem(a) + TA._pem(s), TA._pem(b) + TA._pem(s), TA._pem(s)])
        self.assertEqual(list(TA._pin_sets(TA._pem(a) + TA._pem(b), s)), [TA._pem(a) + TA._pem(b), TA._pem(a), TA._pem(b)])
        self.assertEqual(list(TA._pin_sets(TA._pem(a), s)), [TA._pem(a)])
        self.assertEqual(list(TA._pin_sets(TA._pem(a) + TA._pem(b), s, loads=lambda: False)), [TA._pem(a) + TA._pem(b)])

    def test_the_tokens_own_signature_over_md5_or_sha1(self):
        """spec §5 step 7 (0.15.0): a chain signed with SHA-256, the token signed by an RSA key over MD5 or SHA-1
        (`openssl cms -sign -md`), in both forms of `sid`. Positive control, measured on 18e8f62: attested (MD5 with the
        issuer and serial number, SHA-1 in both forms). The digest a token is signed over is read from the token, not
        presumed from `-md`; which case ran is written in the log, and where CRA_REQUIRE_WEAK_TOKEN is set (the Linux
        runners of the CI) a token not signed over SHA-1 or MD5, or an alias openssl does not take, is a failure: the
        positive controls cannot be lost unseen"""
        require = bool(os.environ.get("CRA_REQUIRE_WEAK_TOKEN"))
        lab = K.Lab(tempfile.mkdtemp(dir=self.td), "x")
        j = lab.j
        K._run("openssl", "req", "-newkey", "rsa:2048", "-nodes", "-keyout", j("rsa.key"), "-out", j("rsa.csr"), "-subj",
               "/CN=x-rsa-tsa", "-config", j("req.cnf"))
        K._run("openssl", "x509", "-req", "-in", j("rsa.csr"), "-CA", j("ca.crt"), "-CAkey", j("ca.key"), "-set_serial", "77",
               "-sha256", "-days", "2", "-extfile", j("ext.cnf"), "-extensions", "v3_tsa", "-out", j("rsa.crt"))
        names = {"sha1": ("SHA-1", "2b0e03021a"), "md5": ("MD5", "2a864886f70d0205")}
        made = []
        for md, want in (("sha256", True), ("sha1", False), ("md5", False)):
            for key_id in (False, True):
                lte, s = LongTermEvidence(K.D), Signer("test-keyid")
                with open(j("in.der"), "wb") as f:
                    f.write(lab.token(lte.anchor_imprint(s, tsa_hash="sha256")))
                K._run("openssl", "cms", "-verify", "-noverify", "-inform", "DER", "-in", j("in.der"), "-binary", "-out", j("tst.der"))
                try:
                    K._run("openssl", "cms", "-sign", "-binary", "-nodetach", "-econtent_type", K.OID_TSTINFO,
                           *(["-keyid"] if key_id else []), "-cades", "-md", md, "-nosmimecap", "-signer", j("rsa.crt"), "-inkey",
                           j("rsa.key"), "-certfile", j("ca.crt"), "-in", j("tst.der"), "-outform", "DER", "-out", j("re.der"))
                except subprocess.CalledProcessError as e:
                    sys.stderr.write("cms -sign -md %s refused: %s ... " % (md, e.stderr[-120:]))
                    self.assertNotEqual(md, "sha256")   # an openssl that does not sign over this digest: the cases below still hold
                    self.assertFalse(require, e.stderr)
                    continue
                with open(j("re.der"), "rb") as f:
                    tok = f.read()
                if md != "sha256":
                    name, oid_hex = names[md]
                    signed = TA._weak_signer_digest(tok) is not None   # what the token says, not what -md asked
                    sys.stderr.write("token of cms -sign -md %s (keyid %s) signed over %s: %s ... "
                                     % (md, key_id, name, "yes" if signed else "no"))
                    self.assertTrue(signed or not require, "openssl did not sign the token over " + name)
                    if not signed:   # the name of the digest written in: the signature no longer verifies, the rule still holds
                        tok = with_digest_oid(tok, bytes.fromhex(oid_hex))
                    self.assertIn("over %s " % name, TA._weak_signer_digest(tok))
                else:
                    self.assertIsNone(TA._weak_signer_digest(tok))
                made.append(md)
                lte.seal(s, None, ts_source="rfc3161", token_b64=base64.b64encode(tok).decode())
                fn = TA.make_timestamp_trust_fn(lte, [lab.ca])
                self.assertEqual((fn(lte.records[0]), fn.log[-1]["reason"]), (want, None if want else "signature_invalid"),
                                 (md, key_id, fn.log))
                if md == "sha1" and signed:
                    # the same token with sha1WithRSAEncryption written where the digest is named (the SignerInfo and
                    # digestAlgorithms, which no signature covers): OpenSSL 3.0.22 verifies it as SHA-1 (attested on
                    # 9426902); OpenSSL 4.1.0 (Windows runners, run 50102013754) does not fetch the alias as a digest
                    alias = with_digest_oid(tok, bytes.fromhex("2a864886f70d010105"))
                    with open(j("alias.der"), "wb") as f:
                        f.write(alias)
                    # positive control: openssl takes the signature, or refuses the alias as an unsupported algorithm
                    # ("unsupported" alone is also in other refusals, so the algorithm's name is asked too)
                    got = subprocess.run(["openssl", "cms", "-verify", "-noverify", "-inform", "DER", "-in", j("alias.der"),
                                          "-binary", "-out", j("alias.out")], capture_output=True, timeout=60)
                    took = got.returncode == 0
                    self.assertTrue(took or (b"unsupported" in got.stderr and b"(sha1WithRSAEncryption" in got.stderr),
                                    got.stderr)
                    sys.stderr.write("alias taken by openssl: %s ... " % ("yes" if took else "no, unsupported"))
                    self.assertTrue(took or not require, got.stderr)
                    why = ("the token's signature is made over the algorithm 1.2.840.113549.1.1.5 "
                           "(SignerInfo digestAlgorithm): not taken since 0.15.0")
                    self.assertEqual(TA._weak_signer_digest(alias), why)
                    lte2 = LongTermEvidence(K.D)
                    lte2.seal(s, None, ts_source="rfc3161", token_b64=base64.b64encode(alias).decode())
                    fn = TA.make_timestamp_trust_fn(lte2, [lab.ca])
                    self.assertFalse(fn(lte2.records[0]), fn.log)
                    self.assertEqual(fn.log[-1]["reason"], "signature_invalid", fn.log)
                    if took:   # openssl verified it: the refusal is the rule's
                        self.assertEqual(fn.log[-1]["detail"], why)
                    made.append("alias")
        self.assertEqual(made[:2], ["sha256", "sha256"])
        if require:   # every token of -md sha1 signed over SHA-1, so every one also gave its alias case
            self.assertEqual(made.count("alias"), made.count("sha1"))

    def test_weak_signer_digest_case_by_case(self):
        """the rule itself, on SignedData made here: no openssl needed"""
        def oid(dotted):
            n = [int(x) for x in dotted.split(".")]
            out = bytes([40 * n[0] + n[1]])
            for v in n[2:]:
                chunk = [v & 0x7F]
                while v > 0x7F:
                    v >>= 7
                    chunk.append(0x80 | (v & 0x7F))
                out += bytes(reversed(chunk))
            return K.der(0x06, out)

        def token(*signer_infos):
            sd = K.der(0x02, b"\x03") + K.der(0x31, b"") + K.der(0x30, oid(K.OID_TSTINFO)) + K.der(0x31, b"".join(signer_infos))
            return K.der(0x30, oid("1.2.840.113549.1.7.2") + K.der(0xA0, K.der(0x30, sd)))

        def si(digest_algorithm, tag=0x30):
            return K.der(tag, K.der(0x02, b"\x01") + K.der(0x30, b"") + digest_algorithm + K.der(0x04, b"sig"))

        def alg(dotted):
            return K.der(0x30, oid(dotted) + K.der(0x05, b""))
        good = "2.16.840.1.101.3.4.2.1"
        for dotted, name in (("1.2.840.113549.2.2", "MD2"), ("1.2.840.113549.2.4", "MD4"), ("1.2.840.113549.2.5", "MD5"),
                             ("1.3.14.3.2.26", "SHA-1")):
            for tok in (token(si(alg(dotted))), token(si(alg(good)), si(alg(dotted))), token(si(alg(dotted)), si(alg(good)))):
                self.assertIn(f"over {name} ", TA._weak_signer_digest(tok))
        for n in range(1, 11):   # SHA-2 and SHA-3: the closed list; 0.17.0: SHA-224 (4) has a day, SHA-512/224 and SHA3-224 none
            dotted = "2.16.840.1.101.3.4.2.%d" % n
            for tok in (token(si(alg(dotted))), token(si(alg(dotted)), si(alg(good)))):
                self.assertEqual([TA._weak_signer_digest(tok, day) is None for day in ("2028-12-31", "2029-01-01")],
                                 {4: [True, False], 5: [False] * 2, 7: [False] * 2}.get(n, [True] * 2), dotted)
        with mock.patch.object(TA, "_check_day", return_value="2029-01-01"):   # no day given: the day of the check
            self.assertIn("SHA-224", TA._weak_signer_digest(token(si(alg("2.16.840.1.101.3.4.2.4")))))
        self.assertEqual(len(SIGNER_DIGESTS), 10)
        bare = K.der(0x30, K.der(0x02, b"\x01") + K.der(0x30, b"") + alg("1.2.840.113549.2.5"))   # nothing after the digest
        self.assertIn("over MD5 ", TA._weak_signer_digest(token(bare)))
        # anything else is refused by its number: openssl reads the first three as SHA-1, MD5 and MD4 (None on 9426902)
        for dotted in ("1.2.840.113549.1.1.5", "1.2.840.113549.1.1.4", "1.2.840.113549.1.1.3", "1.3.36.3.2.1",
                       "1.2.840.10045.4.1", "2.16.840.1.101.3.4.2.11", "2.16.840.1.101.3.4.2.0", "1.2.840.113549.2.55"):
            for tok in (token(si(alg(dotted))), token(si(alg(good)), si(alg(dotted))), token(si(alg(dotted)), si(alg(good)))):
                self.assertEqual(TA._weak_signer_digest(tok), f"the token's signature is made over the algorithm {dotted} "
                                                              "(SignerInfo digestAlgorithm): not taken since 0.15.0")
        for tok in (token(), token(si(K.der(0x04, b"x"))), token(si(K.der(0x30, b""))), token(si(K.der(0x30, K.der(0x04, b"x")))),
                    token(K.der(0x04, b"x")), token(K.der(0x30, K.der(0x02, b"\x01"))), b"", b"\x30\x00", token(si(alg(good)))[:-3],
                    token(si(alg(good), tag=0x31)), token(si(alg(good)), si(alg(good), tag=0x31)),   # a SignerInfo that is a SET
                    token(si(K.der(0x31, oid(good) + K.der(0x05, b""))))):                            # digestAlgorithm a SET
            self.assertIsNotNone(TA._weak_signer_digest(tok), tok.hex())


if __name__ == "__main__":
    unittest.main()
