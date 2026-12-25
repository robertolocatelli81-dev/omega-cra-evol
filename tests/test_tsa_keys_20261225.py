# SPDX-License-Identifier: AGPL-3.0-or-later
"""spec/TIME_ANCHOR.md §5 step 8 and "The day" (0.17.0): every key of the path of a TSA (the signer's, an intermediate's, the
pinned certificate's) is judged by rule 6 of omega-nucleo-comune, in both forms of `sid`. Positive control, measured on 0.16.0
with OpenSSL 3.0.22: the records of test_a_key_not_admitted_anywhere_on_the_path (RSA of 1024 bits, secp256k1, P-224) and of
test_a_key_anyone_signs_under were attested. A certificate of such a key beside the path changes nothing; a renewed record is
judged on the day of the next one."""
import base64
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)
import test_time_anchor_key_id_20261117 as K  # noqa: E402
from omega_cra_evol import time_anchor as TA  # noqa: E402
from omega_cra_evol.longterm import LongTermEvidence, Signer  # noqa: E402

P256 = ("ec", "ec_paramgen_curve:P-256")
WEAK = {"RSA 1024": ("rsa", "rsa_keygen_bits:1024"), "secp256k1": ("ec", "ec_paramgen_curve:secp256k1"),
        "P-224": ("ec", "ec_paramgen_curve:secp224r1")}
FORMS = ("serial", "serial, a list of ESSCertIDs", "key id")   # the first goes through `ts -verify`, the others through `verify`
NO_LIST = (FORMS[0], FORMS[2])                # the list names the intermediate, so no other is used
GOOD = {"RSA 2048": ("rsa", "rsa_keygen_bits:2048"), "RSA 3072": ("rsa", "rsa_keygen_bits:3072"), "P-384": ("ec", "ec_paramgen_curve:P-384")}


class Path:
    """a root, an intermediate and a TSA, each with a key of its kind; tokens in both forms of `sid`"""

    def __init__(self, td, root=P256, sub=P256, tsa=P256):
        self.lab = K.Lab(tempfile.mkdtemp(dir=td), "x")   # its configuration files; its certificates are replaced here
        j = self.j = self.lab.j
        above = None
        for name, (alg, opt), ext in (("root", root, "v3_ca"), ("ca", sub, "v3_ca"), ("tsa", tsa, "v3_tsa")):
            K._run("openssl", "genpkey", "-algorithm", alg, "-pkeyopt", opt, *(["-pkeyopt", "ec_param_enc:named_curve"] if alg == "ec" else []),
                   "-out", j(name + ".key"))
            K._run("openssl", "req", "-new", "-key", j(name + ".key"), "-out", j(name + ".csr"), "-subj", "/CN=x-" + name, "-config", j("req.cnf"))
            by = ("-signkey", j("root.key")) if above is None else ("-CA", j(above + ".crt"), "-CAkey", j(above + ".key"))
            K._run("openssl", "x509", "-req", "-in", j(name + ".csr"), *by, "-set_serial", "9", "-sha256", "-days", "2",
                   "-extfile", j("ext.cnf"), "-extensions", ext, "-out", j(name + ".crt"))
            above = name

    def seal(self, lte, form, change=lambda t: t):
        s = Signer("test-keyid")
        tok = self.lab.token(lte.anchor_imprint(s), chain=form == FORMS[1])
        lte.seal(s, None, ts_source="rfc3161", token_b64=base64.b64encode(change(self.lab.resign(tok) if form == FORMS[2] else tok)).decode())
        return lte


def pem(*paths):
    out = b""
    for p in paths:
        with open(p, "rb") as f:
            out += f.read()
    return out


def with_certificates(token, ders):
    """the token with these certificates and no other: the field is under no signature (RFC 5652 §5.1)"""
    ci = TA._items(TA._one(token, 0x30))
    sd = [(t, b"".join(ders) if t == 0xA0 else v) for t, v in TA._signed_data(token)]
    return K.der(0x30, K.der(*ci[0]) + K.der(0xA0, K.der(0x30, b"".join(K.der(t, v) for t, v in sd))))


def cross(path, by, name="cross", subject="x-ca", days="3"):
    """a certificate for the key of the intermediate of `path`, by `by`.crt and .key, as DER"""
    j = path.j
    K._run("openssl", "req", "-new", "-key", j("ca.key"), "-out", j(name + ".csr"), "-subj", "/CN=" + subject, "-config", j("req.cnf"))
    K._run("openssl", "x509", "-req", "-in", j(name + ".csr"), "-CA", by + ".crt", "-CAkey", by + ".key", "-set_serial", "21",
           "-sha256", "-days", days, "-extfile", j("ext.cnf"), "-extensions", "v3_ca", "-out", j(name + ".crt"))
    return K.first_der(j(name + ".crt"))


@K.NEEDS
class TsaKeys(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.td, ignore_errors=True)

    def answers(self, lte, pins):
        fn = TA.make_timestamp_trust_fn(lte, pins)
        got = [fn(r) for r in lte.records]
        self.assertEqual([e["ok"] for e in fn.log], got)            # one entry for each answer
        return got, fn.log

    def check(self, path, pins, want, change=lambda t: t, says=None, forms=FORMS):
        for form in forms:
            got, log = self.answers(path.seal(LongTermEvidence(K.D), form, change), pins)
            self.assertEqual((got, log[0]["reason"]), ([want], None if want else "not_issued_by_pinned_tsa"), (form, log))
            if says:
                self.assertIn(says, log[0]["detail"])

    def test_admitted_keys(self):
        for name, kind in GOOD.items():
            with self.subTest(name):
                p = Path(self.td, kind, kind, kind)
                for pin in ("root.crt", "ca.crt", "tsa.crt"):
                    self.check(p, [p.j(pin)], True)

    def test_a_key_not_admitted_anywhere_on_the_path(self):
        for name, kind in WEAK.items():
            for role in ("root", "sub", "tsa"):
                with self.subTest(name, role=role):
                    p = Path(self.td, **{role: kind})
                    self.check(p, [p.j("root.crt")], False, says="weak_key")
        p, good = Path(self.td, root=WEAK["RSA 1024"]), Path(self.td)
        for pins in ([p.j("root.crt"), good.j("root.crt")], [good.j("root.crt"), p.j("root.crt")]):   # beside an admitted pin
            self.check(p, pins, False, says="weak_key")
        p = Path(self.td, tsa=WEAK["RSA 1024"])
        self.check(p, [p.j("tsa.crt")], False, says="weak_key")      # pinned itself: the key still signs the token

    def test_a_weak_certificate_off_the_path_changes_nothing(self):
        p, other = Path(self.td), Path(self.td, WEAK["RSA 1024"], WEAK["RSA 1024"], WEAK["RSA 1024"])
        extra = [K.first_der(other.j(n)) for n in ("ca.crt", "root.crt")]     # the names of the ones on the path
        for more in (lambda t: with_certificates(t, extra + TA._token_certificates(t)),
                     lambda t: with_certificates(t, TA._token_certificates(t) + extra)):
            self.check(p, [p.j("root.crt")], True, change=more)
        for pins in ([p.j("root.crt"), other.j("root.crt")], [other.j("root.crt"), p.j("root.crt")]):
            self.check(p, pins, True)
        weak_root = Path(self.td, root=WEAK["RSA 1024"])              # the path ends at the pinned intermediate, below that root
        self.check(weak_root, [weak_root.j("ca.crt")], True)
        root = K.first_der(weak_root.j("root.crt"))                   # so it does when the token carries that root
        self.check(weak_root, [weak_root.j("ca.crt")], True, change=lambda t: with_certificates(t, TA._token_certificates(t) + [root]))

    def test_two_certificates_of_one_intermediate(self):
        """a cross-certificate under a root that is not pinned, or whose key is not admitted, beside the valid one: each order, and
        with a certificate that the intermediate and another certify in a circle. 0.16.0 refused it when it came first under a root not pinned"""
        p, other, weak = Path(self.td), Path(self.td), Path(self.td, root=WEAK["RSA 1024"])
        j = p.j
        root = j("root.crt")
        for by, pins in ((other, [root]), (weak, [root, weak.j("root.crt")]), (weak, [weak.j("root.crt"), root])):
            c = cross(p, by.j("root"))
            for change in (lambda t: with_certificates(t, [c] + TA._token_certificates(t)),
                           lambda t: with_certificates(t, TA._token_certificates(t) + [c])):
                self.check(p, pins, True, change=change)
                self.check(p, [by.j("root.crt")], by is other, change=change, forms=NO_LIST)
                self.check(p, [Path(self.td).j("root.crt")], False, change=change)
        K._run("openssl", "req", "-new", "-x509", "-key", j("ca.key"), "-out", j("ring.crt"), "-subj", "/CN=x-ring", "-days", "2",
               "-config", j("req.cnf"), "-extensions", "v3_ca")
        for n in ("ring", "a"):
            shutil.copy(j("ca.key"), j(n + ".key"))
        a = cross(p, j("ring"), "a")                                  # x-ca, by x-ring
        b = cross(p, j("a"), "b", "x-ring")                           # x-ring, by x-ca
        self.check(p, [root], True, change=lambda t: with_certificates(t, [a, b] + TA._token_certificates(t)))

    def test_the_search_for_a_path_has_an_end(self):
        p, other = Path(self.td), Path(self.td)
        many = [cross(p, other.j("root"), days=str(3 + n)) for n in range(TA.SEARCH_CERTIFICATES)]
        good, tsa = K.first_der(p.j("ca.crt")), K.first_der(p.j("tsa.crt"))
        for pool, want in ((many[1:] + [good], True), (many + [good], False)):
            self.check(p, [p.j("root.crt")], want, change=lambda t: with_certificates(t, [tsa] + pool), forms=NO_LIST)
        self.assertEqual((TA.SEARCH_CERTIFICATES, TA.SEARCH_CALLS), (32, 256))        # the numbers of the specification
        self.assertIs(TA._issued_by_name(b"0\0", good), False)
        links = []
        with mock.patch.object(TA, "_certifies", lambda *a: links.append(a) is None), mock.patch.object(TA, "_issued_by_name", return_value=True):
            for each, paths, tried in ((257, 0, 0), (256, 1, 0), (224, 1, 32), (100, 2, 32), (3, 8, 218)):   # each certifies each: no end
                links.clear()
                got = sum(1 for _ in TA._paths_up(tsa, many, 0, self.td, 5, each))
                self.assertEqual((got, len(links)), (paths, tried), each)

    def test_a_valid_token_takes_one_check(self):
        p, runs, real = Path(self.td), [], TA._openssl
        with mock.patch.object(TA, "_openssl", lambda a, *r, **k: (runs.append(a[0]), real(a, *r, **k))[1]):
            self.check(p, [p.j("root.crt")], True, forms=FORMS[:1])
        self.assertEqual(runs.count("ts"), 1, runs)

    def test_a_refusal_is_judged_once_without_a_proof(self):
        """the last record, or one the next of which is of today: no second check"""
        p, lte, seen = Path(self.td), LongTermEvidence(K.D), []
        for _ in range(2):
            p.seal(lte, FORMS[0])
        with mock.patch.object(TA, "token_with_admitted_certificates", lambda *a, **k: seen.append(k["at"])):
            fn = TA.make_timestamp_trust_fn(lte, [p.j("root.crt")])
            self.assertEqual([fn(lte.records[1]), len(seen)], [False, 2])   # once for the record, once for the day of the first
            self.assertEqual([fn(lte.records[0]), len(seen)], [False, 3])

    def test_the_folder_is_of_its_owner_alone(self):
        p, seen, real = Path(self.td), [], TA.private_tmpdir

        def folder(prefix):
            seen.append(real(prefix))
            if os.name != "nt":
                self.assertEqual(os.stat(seen[-1]).st_mode & 0o077, 0)
            return seen[-1]
        with mock.patch.object(TA, "private_tmpdir", folder):
            self.check(p, [p.j("root.crt")], True)
        self.assertEqual([len(seen), any(map(os.path.exists, seen))], [len(FORMS), False])

    def test_a_key_anyone_signs_under(self):
        """a pinned root with the Ed25519 key 01||0^31, of small order, "signs" the certificate of a TSA with the signature
        01||0^63, made by one without a private key: openssl verifies it"""
        p = Path(self.td)
        j = p.j
        K._run("openssl", "genpkey", "-algorithm", "ed25519", "-out", j("ca.key"))
        K._run("openssl", "req", "-new", "-x509", "-key", j("ca.key"), "-out", j("ca.crt"), "-subj", "/CN=x-ca", "-days", "2",
               "-config", j("req.cnf"), "-extensions", "v3_ca")
        K._run("openssl", "x509", "-req", "-in", j("tsa.csr"), "-CA", j("ca.crt"), "-CAkey", j("ca.key"), "-set_serial", "9",
               "-days", "2", "-extfile", j("ext.cnf"), "-extensions", "v3_tsa", "-out", j("tsa.crt"))
        self.check(p, [j("ca.crt")], True)                            # control: the same path with a real key and signature
        point = bytes([1]) + bytes(31)
        ca, tsa = K.first_der(j("ca.crt")), K.first_der(j("tsa.crt"))
        spki = bytes.fromhex("302a300506032b6570032100")
        self.assertEqual(ca.count(spki), 1)
        i = ca.index(spki) + len(spki)
        forged = {"ca.crt": ca[:i] + point + ca[i + 32:], "tsa.crt": tsa[:-64] + point + bytes(32)}
        for name, der in forged.items():
            with open(j(name), "wb") as f:
                f.write(TA._pem(der))
        r = subprocess.run(["openssl", "verify", "-auth_level", "2", "-CAfile", j("ca.crt"), "-partial_chain", j("tsa.crt")], capture_output=True)
        self.assertEqual(r.returncode, 0, r.stderr)                   # positive control: openssl accepts the forged link
        self.check(p, [j("ca.crt")], False, says="eddsa_point")

    def test_pins_that_are_not_certificates_alone(self):
        p, weak = Path(self.td), Path(self.td, root=WEAK["RSA 1024"])
        K._run("openssl", "x509", "-in", p.j("root.crt"), "-addtrust", "timeStamping", "-trustout", "-out", p.j("trusted.crt"))
        K._run("openssl", "x509", "-in", p.j("root.crt"), "-addreject", "anyExtendedKeyUsage", "-trustout", "-out", p.j("no.crt"))
        key = pem(p.j("ca.key"))                                       # another PEM block beside the certificate
        for pins, want in ((pem(p.j("root.crt")) + key, True), (key + pem(p.j("root.crt"), weak.j("root.crt")), True),
                           (pem(p.j("trusted.crt"), p.j("ca.crt")), True),
                           (pem(p.j("no.crt"), p.j("root.crt"), weak.j("root.crt")), False)):   # a subset would drop the refusal
            self.check(p, [pins], want)
        self.check(weak, [pem(weak.j("root.crt")) + key], False, says="weak_key")

    def test_a_renewed_record_is_judged_on_the_day_of_the_next(self):
        """RSA of 2048 bits is admitted before 2029-01-01"""
        old, new = Path(self.td, *[GOOD["RSA 2048"]] * 3), Path(self.td)
        stranger = Path(self.td)
        for form in FORMS:
            def chain(*paths):
                lte = LongTermEvidence(K.D)
                for p in paths:
                    p.seal(lte, form)
                return lte
            pins = [old.j("root.crt"), new.j("root.crt")]
            for day, paths, want in (("2028-12-31", [old], [True]), ("2029-01-01", [old], [False]), ("2029-01-01", [new], [True]),
                                     ("2029-01-01", [old, new], [True, True]), ("2029-01-01", [old, old, new], [True] * 3),
                                     ("2029-01-01", [old, old], [False, False]), ("2029-01-01", [new, old], [True, False]),
                                     ("2029-01-01", [old, stranger], [False, False]),      # the next record is not attested
                                     ("2029-01-01", [old, stranger, new], [False, False, True])):
                with self.subTest(form=form, day=day, want=want), mock.patch.object(TA, "_check_day", return_value=day):
                    got, log = self.answers(chain(*paths), pins)
                    self.assertEqual(got, want, log)
            weak = Path(self.td, tsa=WEAK["secp256k1"])                # admitted on no day: no proof keeps it
            got, log = self.answers(chain(weak, new), [weak.j("root.crt"), new.j("root.crt")])
            self.assertEqual(got, [False, True], log)

    def test_the_digest_of_a_renewed_token_is_judged_on_the_day_of_the_next(self):
        """a digest admitted before 2029-01-01, as SHA-224 is; one admitted on no day is not kept by a renewal"""
        old, new = Path(self.td), Path(self.td)
        real = TA._weak_signer_digest
        lte = new.seal(old.seal(LongTermEvidence(K.D), FORMS[0]), FORMS[0])
        first = base64.b64decode(lte.records[0]["token_b64"])
        for until, want in (("2029-01-01", True), ("1970-01-01", False)):
            with mock.patch.object(TA, "_check_day", return_value="2029-01-01"), mock.patch.object(
                    TA, "_weak_signer_digest", lambda t, at=None: "weak" if t == first and at >= until else real(t, at)):
                self.assertEqual(self.answers(lte, [old.j("root.crt"), new.j("root.crt")])[0], [want, True])

    def test_the_answers_kept_are_of_this_chain(self):
        """a chain changed between two calls is judged again"""
        old, new = Path(self.td, *[GOOD["RSA 2048"]] * 3), Path(self.td)
        lte = new.seal(old.seal(LongTermEvidence(K.D), FORMS[0]), FORMS[0])
        fn = TA.make_timestamp_trust_fn(lte, [old.j("root.crt"), new.j("root.crt")])
        with mock.patch.object(TA, "_check_day", return_value="2029-01-01"):
            self.assertIs(fn(lte.records[0]), True)
            for change in (lambda: lte.records[1].update(token_sha3="0" * 64), lambda: lte.records.__setitem__(1, "x")):
                change()
                self.assertIs(fn(lte.records[0]), False)
            lte.records.pop()
            self.assertIs(fn(lte.records[0]), False)


if __name__ == "__main__":
    unittest.main()
