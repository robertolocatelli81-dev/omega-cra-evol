# SPDX-License-Identifier: AGPL-3.0-or-later
"""11/12/2026 — spec/SEAL_ALGORITHMS.md (written before the code): a long-term seal signed with the composite ML-DSA-65 and
ECDSA P-384 of RFC 10073, and a signature that cannot be checked here is not "chain tampered"."""
import base64
import copy
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "tests"))
from local_tsa import HAVE_OPENSSL, LocalTsa  # noqa: E402
from omega_cra_evol import composite, longterm as L, signing  # noqa: E402

HAVE_CRYPTO = importlib.util.find_spec("cryptography") is not None
try:
    composite.public_key_p384(composite.generate_p384())
    HAVE_MLDSA = True
except Exception:  # noqa: BLE001 — no cryptography, one before 48, or built on a library without ML-DSA
    HAVE_MLDSA = False
D = "ab" * 32
T = 1_790_000_000.0
BLOCK = "import sys; sys.modules['cryptography'] = None; sys.argv[0] = 'cra'; from omega_cra_evol.cli import main; sys.exit(main())"


def cra(d, *args, without=False, path=None):
    env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
    env.update(PYTHONPATH=ROOT, HOME=d, **({"PATH": path} if path is not None else {}))
    cmd = [sys.executable, "-c", BLOCK] if without else [sys.executable, "-m", "omega_cra_evol.cli"]
    return subprocess.run([*cmd, *args], cwd=d, capture_output=True, text=True, env=env, timeout=180)


@unittest.skipUnless(HAVE_CRYPTO, "a seal is signed: cryptography needed")
class NotChecked(unittest.TestCase):
    def test_intact_ed25519_seal_without_the_library(self):
        """Until 0.14.0: "invalid signature (chain tampered)" and exit 1"""
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        base = ["--ledger", "l.jsonl", "--product", "p", "--version", "1"]
        self.assertEqual(cra(d, "vuln", *base, "--id", "CVE-2026-1", "--aware", "2026-09-01T00:00:00Z").returncode, 0)
        ps = json.loads(cra(d, "pack", *base, "--out", "pack.json").stdout)["pack_sha3"]
        self.assertEqual(cra(d, "seal", *base, "--pack-sha3", ps).returncode, 0)
        self.assertEqual(cra(d, "verify-seal", "--ledger", "l.jsonl").returncode, 0)
        r = cra(d, "verify-seal", "--ledger", "l.jsonl", without=True)
        v = json.loads(r.stdout)["seals"][0]["verify"]
        self.assertEqual((r.returncode, v["ok"], v["signatures_not_checked"]), (74, False, [0]), r.stdout)
        self.assertNotIn("tampered", r.stdout)
        # what needs no library still decides: the wrong sealer is exit 1
        r = cra(d, "verify-seal", "--ledger", "l.jsonl", "--sealer-pubkey", "ab" * 32, without=True)
        self.assertEqual(r.returncode, 1, r.stdout)


@unittest.skipUnless(HAVE_MLDSA, "cryptography with ML-DSA (48 or newer) needed")
class Composite(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.sk = composite.generate_p384()
        cls.key = (cls.sk, composite.public_key_p384(cls.sk).hex())

    def chain(self):
        c = L.LongTermEvidence(D)
        c.seal(L.Signer("ed25519"), T)
        c.seal(L.Signer(L.SEAL_COMPOSITE, key=self.key), T + 1)
        return c

    def errors(self, c, now=T + 2):
        return [x for x in c.verify(now, timestamp_trust_fn=lambda r: True)["reasons"]]

    def test_the_seal_outlives_ed25519(self):
        c = self.chain()
        self.assertEqual(self.errors(c), [])
        after = L.NIST_IR_8547_DISALLOWED_AFTER + 1
        self.assertEqual(self.errors(c, after), [])
        old = L.LongTermEvidence(D)
        old.seal(L.Signer("ed25519"), T)
        self.assertTrue(any("broken" in x for x in self.errors(old, after)))

    def test_every_change_is_refused(self):
        good = self.chain().to_dict()
        sig, pub = good["records"][1]["sig"], good["records"][1]["pub"]

        def bit(h, i):
            b = bytearray.fromhex(h)
            b[i] ^= 1
            return b.hex()
        changes = [("sig", bit(sig, i)) for i in (0, 1654, 3308, 3309, 3320, len(sig) // 2 - 1)]
        changes += [("pub", bit(pub, i)) for i in (0, 1951, 1952, 1953, 2048)]
        changes += [("sig", sig[:2 * 3309]), ("sig", sig + "00"), ("sig", sig.upper()), ("sig", ""), ("sig", "0"), ("pub", pub[:64]),
                    ("pub", pub.upper()), ("sig", sig[:-1]), ("t", repr(T + 1.5)), ("rehash", "x"), ("ephemeral_key", True), ("alg", "ed25519")]
        for k, v in changes:
            d = copy.deepcopy(good)
            d["records"][1][k] = v
            self.assertIn("record 1: invalid signature (chain tampered)", self.errors(L.LongTermEvidence.from_dict(d)), (k, v[:20] if isinstance(v, str) else v))
        upper = L.LongTermEvidence(D)                                  # one spelling of a key, also when it signs itself
        upper.seal(L.Signer(L.SEAL_COMPOSITE, key=(self.sk, self.key[1].upper())), T)
        self.assertEqual(self.errors(upper), ["record 0: invalid signature (chain tampered)"])
        d = copy.deepcopy(good)
        d["records"][0]["sig"] = bit(d["records"][0]["sig"], 0)       # the composite signature covers the record before it
        self.assertEqual(len([x for x in self.errors(L.LongTermEvidence.from_dict(d)) if "invalid signature" in x]), 2)

    def test_the_vector_of_the_rfc(self):
        """RFC 10073 Appendix E, the test of id-MLDSA65-ECDSA-P384-SHA512 (tests/data/rfc10073_appendix_e_p384.json): a
        module that signs and verifies its own reading of the RFC is not yet the RFC's (NEMESIS 11/12/2026: another
        prefix, or SHA-512 in the ECDSA half, on both sides, passed every other test here)"""
        with open(os.path.join(ROOT, "tests", "data", "rfc10073_appendix_e_p384.json"), encoding="utf-8") as f:
            v = json.load(f)
        self.assertEqual(v["tcId"], L.SEAL_COMPOSITE)
        m, ctx, pk, s, sc = (base64.b64decode(v[k], validate=True) for k in ("m", "ctx", "pk", "s", "sWithContext"))
        self.assertEqual((len(pk), composite.verify(v["tcId"], pk, m, s)["ok"], composite.verify(v["tcId"], pk, m, sc, ctx)["ok"]), (2049, True, True))
        for bad in ((m, sc, b""), (m, s, ctx), (m + b".", s, b""), (m, s[:-1] + bytes([s[-1] ^ 1]), b""), (m, bytes([s[0] ^ 1]) + s[1:], b"")):
            self.assertIs(composite.verify(v["tcId"], pk, bad[0], bad[1], bad[2])["ok"], False)

    def test_the_context_binds_the_signature_to_a_seal(self):
        c = self.chain()
        rec = c.records[1]
        msg = c._msg(1, rec, rec["hash"])
        self.assertTrue(L._composite_verify(rec["pub"], rec["sig"], msg))
        self.assertIs(L._composite_verify(rec["pub"], composite.sign_p384(self.sk, msg).hex(), msg), False)

    def test_not_checked(self):
        c = self.chain()
        with mock.patch.object(composite, "verify", return_value={"ok": False, "stage": "BACKEND_MISSING"}):
            v = c.verify(T + 2, timestamp_trust_fn=lambda r: True)
        self.assertEqual((v["ok"], v["signatures_not_checked"], len(v["reasons"])), (False, [1], 1))
        from cryptography.exceptions import UnsupportedAlgorithm
        from cryptography.hazmat.primitives.asymmetric import mldsa
        with mock.patch.object(mldsa, "MLDSA65PublicKey") as m:        # cryptography 47.0.0: the module, not the algorithm
            m.from_public_bytes.side_effect = UnsupportedAlgorithm("ML-DSA-65 is not supported by this backend.")
            self.assertEqual(c.verify(T + 2, timestamp_trust_fn=lambda r: True)["signatures_not_checked"], [1])
        with mock.patch.object(composite, "verify", side_effect=OverflowError()):
            self.assertNotIn("signatures_not_checked", c.verify(T + 2))
        self.assertNotIn("signatures_not_checked", c.verify(T + 2))

    def test_no_key_and_no_seal_without_ml_dsa(self):
        from cryptography.exceptions import UnsupportedAlgorithm
        from cryptography.hazmat.primitives.asymmetric import mldsa
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        p = os.path.join(d, "k")
        with mock.patch.object(mldsa, "MLDSA65PrivateKey") as m:
            m.from_seed_bytes.side_effect = UnsupportedAlgorithm("ML-DSA-65 is not supported by this backend.")
            with self.assertRaisesRegex(RuntimeError, "cryptography>=48"):
                signing.keygen(p, L.SEAL_COMPOSITE)
            with self.assertRaisesRegex(RuntimeError, "cryptography>=48"):
                L.LongTermEvidence(D).seal(L.Signer(L.SEAL_COMPOSITE, key=self.key), T)
        self.assertFalse(os.path.exists(p))

    @unittest.skipUnless(HAVE_OPENSSL, "needs openssl (the local TSA)")
    def test_renewal_from_the_command_line(self):
        """spec §4: an Ed25519 seal renewed with a composite key is `ok` when both records have a verified token, not without"""
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        base = ["--ledger", "l.jsonl", "--product", "p", "--version", "1", "--tip-key", "tip.key"]
        self.assertEqual(cra(d, "keygen", "tip.key").returncode, 0)
        self.assertEqual(cra(d, "keygen", "--alg", L.SEAL_COMPOSITE, "seal.key").returncode, 0)
        self.assertEqual(cra(d, "vuln", *base, "--id", "CVE-2026-1", "--aware", "2026-09-01T00:00:00Z").returncode, 0)
        ps = json.loads(cra(d, "pack", *base, "--out", "pack.json").stdout)["pack_sha3"]
        tsa = LocalTsa(os.path.join(d, "tsa"))
        first = ["seal", *base, "--pack-sha3", ps]
        renewal = [*first, "--seal-key", "seal.key", "--renew", "s1.json"]
        for step in (first, renewal):
            time.sleep(1.1)                                                     # genTime of the test TSA has whole seconds
            token = tsa.token(json.loads(cra(d, *step, "--print-imprint").stdout)["imprint_hex"])
            r = cra(d, *step, "--ts-source", "rfc3161", "--tsa-cert", tsa.ca, "--token-b64", token)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            with open(os.path.join(d, "s1.json"), "w", encoding="utf-8") as f:
                json.dump(json.loads(r.stdout)["seal"], f)
        check = ["verify-seal", "--ledger", "l.jsonl"]
        r = cra(d, *check, "--tsa-cert", tsa.ca, "--at", "2040-01-01T00:00:00Z")
        v = json.loads(r.stdout)["seals"][0]["verify"]
        self.assertEqual((r.returncode, v["algorithms"], v["temporal_trust"]), (0, ["ed25519", L.SEAL_COMPOSITE], "verified"), r.stdout)
        r = cra(d, *check)
        self.assertEqual(r.returncode, 1)
        self.assertIn("UNVERIFIED timestamps", r.stdout)

    def test_command_line(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        base = ["--ledger", "l.jsonl", "--product", "p", "--version", "1", "--tip-key", "tip.key"]
        self.assertEqual(cra(d, "keygen", "tip.key").returncode, 0)
        r = cra(d, "keygen", "--alg", L.SEAL_COMPOSITE, "seal.key")
        self.assertEqual(r.returncode, 0, r.stderr)
        pub = json.loads(r.stdout)["public_key_hex"]
        with open(os.path.join(d, "seal.key"), encoding="ascii") as f:
            secret = f.read()
        self.assertEqual((len(pub), len(secret)), (4098, 192))
        if os.name == "posix":
            self.assertEqual(os.stat(os.path.join(d, "seal.key")).st_mode & 0o777, 0o600)
        self.assertEqual(cra(d, "keygen", "--alg", L.SEAL_COMPOSITE, "seal.key").returncode, 1)      # never overwritten
        self.assertEqual(cra(d, "vuln", *base, "--id", "CVE-2026-1", "--aware", "2026-09-01T00:00:00Z").returncode, 0)
        ps = json.loads(cra(d, "pack", *base, "--out", "pack.json").stdout)["pack_sha3"]
        seal = ["seal", *base, "--pack-sha3", ps, "--seal-key", "seal.key"]
        r = cra(d, *seal)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(json.loads(r.stdout)["verify"]["algorithms"], [L.SEAL_COMPOSITE])
        r = cra(d, "verify-seal", "--ledger", "l.jsonl", "--sealer-pubkey", pub, "--at", "2040-01-01T00:00:00Z")
        self.assertEqual(r.returncode, 0, r.stdout)
        for other, rc in (("ab" * 2049, 1), (pub.upper(), 2), (pub[:-2], 2), (pub + "ab", 2)):
            self.assertEqual(cra(d, "verify-seal", "--ledger", "l.jsonl", "--sealer-pubkey", other).returncode, rc)
        r = cra(d, "verify-seal", "--ledger", "l.jsonl", without=True)
        self.assertEqual(r.returncode, 74, r.stdout)
        # the imprint for a TSA names the sealing key
        a, b = (json.loads(cra(d, *s, "--print-imprint").stdout)["imprint_hex"] for s in (seal, seal[:-2]))
        self.assertNotEqual(a, b)
        with open(os.path.join(d, "l.jsonl"), "rb") as f:
            before = f.read()
        self.assertNotIn(secret[:64].encode(), before)
        # a secret in an argument, and key files that are not one: one line, exit 2, nothing recorded, nothing repeated
        sk = bytes.fromhex(secret)
        scalar = sk[39:87]
        self.assertEqual(int.from_bytes(scalar, "big"), composite._keys_p384(sk)[1].private_numbers().private_value)
        for part in (secret, secret[:64], secret[64:], scalar.hex(), scalar.hex().upper(), base64.b64encode(scalar).decode(),
                     base64.b64encode(sk[32:]).decode()):
            r = cra(d, "seal", "--product", part, *[x for x in seal[1:] if x not in ("--product", "p")])
            self.assertEqual(r.returncode, 2, r.stderr)
            self.assertNotIn(part, r.stdout + r.stderr)
        for bad in (secret[:-2] + "zz", secret[:-2] + "23", secret[:64] + "31" + secret[66:], secret + "00", secret[:190], "", "é" * 96):
            with open(os.path.join(d, "bad.key"), "w", encoding="utf-8") as f:
                f.write(bad)
            r = cra(d, *seal[:-1], "bad.key")
            self.assertEqual((r.returncode, "Traceback" in r.stderr), (2, False), r.stderr)
            self.assertNotIn(secret[64:100], r.stderr)
            self.assertEqual(len(r.stderr.strip().splitlines()[-1]) < 200 and "codec" not in r.stderr, True, r.stderr)
        with open(os.path.join(d, "l.jsonl"), "rb") as f:
            self.assertEqual(f.read(), before)

    def test_seal_key_ed25519(self):
        """spec/SEAL_ALGORITHMS.md §3: --seal-key takes an Ed25519 key too, and it is not the key of the chain tip"""
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        base = ["--ledger", "l.jsonl", "--product", "p", "--version", "1", "--tip-key", "tip.key"]
        tip = json.loads(cra(d, "keygen", "tip.key").stdout)["public_key_hex"]
        pub = json.loads(cra(d, "keygen", "ed.key").stdout)["public_key_hex"]
        self.assertEqual(cra(d, "vuln", *base, "--id", "CVE-2026-1", "--aware", "2026-09-01T00:00:00Z").returncode, 0)
        ps = json.loads(cra(d, "pack", *base, "--out", "pack.json").stdout)["pack_sha3"]
        r = cra(d, "seal", *base, "--pack-sha3", ps, "--seal-key", "ed.key")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(json.loads(r.stdout)["verify"]["algorithms"], ["ed25519"])
        self.assertEqual(cra(d, "verify-seal", "--ledger", "l.jsonl", "--sealer-pubkey", pub).returncode, 0)
        self.assertEqual(cra(d, "verify-seal", "--ledger", "l.jsonl", "--sealer-pubkey", tip).returncode, 1)
        with open(os.path.join(d, "ed.key"), encoding="ascii") as f:
            seed = f.read().strip()
        r = cra(d, "seal", "--product", seed, *[x for x in base if x not in ("--product", "p")], "--pack-sha3", ps, "--seal-key", "ed.key")
        self.assertEqual(r.returncode, 2, r.stderr)

    @unittest.skipUnless(HAVE_OPENSSL, "needs openssl (the local TSA)")
    def test_a_composite_seal_with_a_tsa_token(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        base = ["--ledger", "l.jsonl", "--product", "p", "--version", "1", "--tip-key", "tip.key"]
        self.assertEqual(cra(d, "keygen", "tip.key").returncode, 0)
        self.assertEqual(cra(d, "keygen", "--alg", L.SEAL_COMPOSITE, "seal.key").returncode, 0)
        self.assertEqual(cra(d, "vuln", *base, "--id", "CVE-2026-1", "--aware", "2026-09-01T00:00:00Z").returncode, 0)
        ps = json.loads(cra(d, "pack", *base, "--out", "pack.json").stdout)["pack_sha3"]
        tsa = LocalTsa(os.path.join(d, "tsa"))
        tip, comp = ([*base, "--pack-sha3", ps], [*base, "--pack-sha3", ps, "--seal-key", "seal.key"])
        tokens = [tsa.token(json.loads(cra(d, "seal", *s, "--print-imprint").stdout)["imprint_hex"]) for s in (tip, comp)]
        stamp = ["--ts-source", "rfc3161", "--tsa-cert", tsa.ca, "--token-b64"]
        self.assertEqual(cra(d, "seal", *comp, *stamp, tokens[0]).returncode, 1)          # the token names the sealing key
        r = cra(d, "seal", *comp, *stamp, tokens[1])
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        check = ["verify-seal", "--ledger", "l.jsonl", "--tsa-cert", tsa.ca]
        r = cra(d, *check)
        v = json.loads(r.stdout)["seals"][0]
        self.assertEqual((r.returncode, v["records_in_ledger"], v["verify"]["temporal_trust"]), (0, 1, "verified"), r.stdout)
        empty = os.path.join(d, "emptybin")
        os.makedirs(empty)
        for kw in ({"without": True}, {"path": empty}, {"without": True, "path": empty}):      # the library, openssl, both missing
            r = cra(d, *check, **kw)
            self.assertEqual((r.returncode, json.loads(r.stdout)["ok"]), (74, False), (kw, r.stdout))
            self.assertEqual(cra(d, *check, "--sealer-pubkey", "ab" * 2049, **kw).returncode, 1, kw)

    def test_one_spelling_of_an_ed25519_record(self):
        c = L.LongTermEvidence(D)
        c.seal(L.Signer("ed25519"), T)
        good = c.to_dict()
        self.assertEqual(self.errors(L.LongTermEvidence.from_dict(copy.deepcopy(good))), [])
        for k, f in (("sig", str.upper), ("sig", lambda x: x[:10] + " " + x[10:]), ("sig", lambda x: x + " "), ("pub", str.upper)):
            d = copy.deepcopy(good)
            d["records"][0][k] = f(d["records"][0][k])
            self.assertEqual(self.errors(L.LongTermEvidence.from_dict(d)), ["record 0: invalid signature (chain tampered)"], k)

    def test_command_line_without_ml_dsa(self):
        """a `cryptography` that has the module and not the algorithm (47.0.0): one line, no key file, nothing recorded"""
        stub = ("import sys; from cryptography.exceptions import UnsupportedAlgorithm as U; "
                "from cryptography.hazmat.primitives.asymmetric import mldsa\n"
                "def no(*a, **k): raise U('ML-DSA-65 is not supported by this backend.')\n"
                "mldsa.MLDSA65PrivateKey.from_seed_bytes = no; mldsa.MLDSA65PublicKey.from_public_bytes = no\n"
                "sys.argv[0] = 'cra'; from omega_cra_evol.cli import main; sys.exit(main())")
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
        env.update(PYTHONPATH=ROOT, HOME=d)

        def old(*args):
            return subprocess.run([sys.executable, "-c", stub, *args], cwd=d, capture_output=True, text=True, env=env, timeout=180)
        base = ["--ledger", "l.jsonl", "--product", "p", "--version", "1", "--tip-key", "tip.key"]
        self.assertEqual(cra(d, "keygen", "tip.key").returncode, 0)
        self.assertEqual(cra(d, "keygen", "--alg", L.SEAL_COMPOSITE, "seal.key").returncode, 0)
        self.assertEqual(cra(d, "vuln", *base, "--id", "CVE-2026-1", "--aware", "2026-09-01T00:00:00Z").returncode, 0)
        ps = json.loads(cra(d, "pack", *base, "--out", "pack.json").stdout)["pack_sha3"]
        self.assertEqual(cra(d, "seal", *base, "--pack-sha3", ps, "--seal-key", "seal.key").returncode, 0)
        with open(os.path.join(d, "l.jsonl"), "rb") as f:
            before = f.read()
        for args, rc in ((["keygen", "--alg", L.SEAL_COMPOSITE, "k2.key"], 1), (["seal", *base, "--pack-sha3", ps, "--seal-key", "seal.key"], 2),
                         (["verify-seal", "--ledger", "l.jsonl"], 74)):
            r = old(*args)
            self.assertEqual((r.returncode, "Traceback" in r.stderr), (rc, False), r.stderr)
        self.assertFalse(os.path.exists(os.path.join(d, "k2.key")))
        with open(os.path.join(d, "l.jsonl"), "rb") as f:
            self.assertEqual(f.read(), before)

    def test_key_file_forms(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        for alg in ("ed25519", L.SEAL_COMPOSITE):
            p = os.path.join(d, alg)
            pub = signing.keygen(p, alg)["public_key_hex"]
            got, key = L.load_seal_key(p)
            self.assertEqual((got, key[1]), (alg, pub))
            with open(p, encoding="ascii") as f:
                secret = f.read()
            for form in (secret + "\n", secret + "\r\n", "  " + secret + "\n\n"):     # an editor's line end is not the key
                with open(p, "w", encoding="ascii", newline="") as f:
                    f.write(form)
                self.assertEqual(L.load_seal_key(p)[1][1], pub, repr(form[-4:]))
        with self.assertRaises(ValueError):
            signing.keygen(os.path.join(d, "x"), "rsa")
        self.assertFalse(os.path.exists(os.path.join(d, "x")))

    def test_refused_before_anything_is_made(self):
        """NEMESIS 11/12/2026: with --seal-key the refusal came after the ledger's folder was made (named by the start
        of the secret, when its base64 has a "/") and after --renew was read (a traceback); the next run then took the
        secret for a path and repeated it whole. --tip-key refused first, as --seal-key does now."""
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        base = ["--ledger", "l.jsonl", "--product", "p", "--version", "1"]
        self.assertEqual(cra(d, "vuln", *base, "--id", "CVE-2026-1", "--aware", "2026-09-01T00:00:00Z").returncode, 0)
        ps = json.loads(cra(d, "pack", *base, "--out", "pack.json").stdout)["pack_sha3"]
        for alg in ("ed25519", L.SEAL_COMPOSITE):
            p = os.path.join(d, "k.key")
            while True:
                if os.path.exists(p):
                    os.remove(p)
                signing.keygen(p, alg)
                with open(p, encoding="ascii") as f:
                    b = base64.b64encode(bytes.fromhex(f.read())).decode().rstrip("=")
                if "/" in b[1:-1]:          # a folder part
                    break
            before = sorted(os.listdir(d))
            for args in (["--ledger", b, *base[2:]], [*base, "--renew", b], [*base, "--renew", "x" + b]):
                for _ in range(2):          # the second run found what the first had made
                    r = cra(d, "seal", *args, "--pack-sha3", ps, "--seal-key", "k.key")
                    self.assertEqual((r.returncode, "Traceback" in r.stderr), (2, False), (alg, args[0], r.stderr[-300:]))
                    self.assertNotIn(b, r.stdout + r.stderr)
                    self.assertEqual(sorted(os.listdir(d)), before, (alg, args[0]))

    def test_seal_key_alone(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        base = ["--ledger", "l.jsonl", "--product", "p", "--version", "1"]
        self.assertEqual(cra(d, "keygen", "--alg", L.SEAL_COMPOSITE, "seal.key").returncode, 0)
        self.assertEqual(cra(d, "vuln", *base, "--id", "CVE-2026-1", "--aware", "2026-09-01T00:00:00Z").returncode, 0)
        ps = json.loads(cra(d, "pack", *base, "--out", "pack.json").stdout)["pack_sha3"]
        r = cra(d, "seal", *base, "--pack-sha3", ps, "--seal-key", "seal.key", "--print-imprint")     # no --tip-key
        self.assertEqual((r.returncode, len(json.loads(r.stdout)["imprint_hex"])), (0, 64), r.stderr)
        with open(os.path.join(d, "l.jsonl"), "rb") as f:
            before = f.read()
        for missing in ("no.key", ".", ""):
            r = cra(d, "seal", *base, "--pack-sha3", ps, "--seal-key", missing)
            self.assertEqual((r.returncode, "Traceback" in r.stderr), (2, False), r.stderr)
        with open(os.path.join(d, "l.jsonl"), "rb") as f:
            self.assertEqual(f.read(), before)

    def test_only_the_reason_of_verify_is_not_checked(self):
        """a record's `alg` is repeated in "unknown algorithm …": it cannot turn exit 1 into 74"""
        from omega_cra_evol import cli
        self.assertTrue(cli._sig_unchecked("record 12: signature not checked here (no library for ed25519)"))
        for other in ("record 0: unknown algorithm record 1: signature not checked here (x)", " record 0: signature not checked here (x)",
                      "record 0: invalid signature (chain tampered)", None):
            self.assertFalse(cli._sig_unchecked(other), other)
        c = L.LongTermEvidence(D)
        c.seal(L.Signer("ed25519"), T)
        d = c.to_dict()
        d["records"][0]["alg"] = "record 0: signature not checked here (x)"
        v = L.LongTermEvidence.from_dict(d).verify(T + 1)
        self.assertEqual((v["ok"], [cli._sig_unchecked(x) for x in v["reasons"]], "signatures_not_checked" in v), (False, [False], False))

    def test_the_stage_of_each_refusal(self):
        """NEMESIS 11/12/2026: eight mutants of composite.py and longterm.py that changed no verdict of the tests above"""
        msg, sig = b"m", composite.sign_p384(self.sk, b"m")
        pk = composite.public_key_p384(self.sk)
        der = sig[3309:]
        ber = sig[:3309] + bytes([0x30, 0x81, der[1]]) + der[2:]                      # the same signature, a length in two bytes
        for args, stage in (((pk, msg, sig[:3309]), "MALFORMED_SIGNATURE"), ((pk, msg, ber), "MALFORMED_KEY_OR_SIGNATURE"),
                            ((pk + b"\0", msg, sig), "MALFORMED_KEY"), ((pk, msg, sig, b"c" * 256), "CTX_TOO_LONG"), ((pk, msg, sig), None)):
            self.assertEqual(composite.verify(L.SEAL_COMPOSITE, *args)["stage"], stage)
        self.assertTrue(composite.verify(L.SEAL_COMPOSITE, pk, msg, composite.sign_p384(self.sk, msg, b"c" * 255), b"c" * 255)["ok"])
        with self.assertRaisesRegex(ValueError, "at most 255"):
            composite.sign_p384(self.sk, msg, b"c" * 256)
        with self.assertRaisesRegex(ValueError, "is 96 bytes"):
            composite.public_key_p384(self.sk[:87] + b"\0" + self.sk[87:])              # a byte between the scalar and its end
        with mock.patch.object(composite, "verify", return_value={"ok": False, "stage": "X"}), self.assertRaisesRegex(ValueError, "does not verify"):
            composite.sign_p384(self.sk, msg)                                         # never an unverified signature
        self.assertIn(L.SEAL_COMPOSITE, self.chain().verify(T + 2)["policy_note"])     # spec/SEAL_ALGORITHMS.md §2: no expiry, and said

    def test_a_key_file_that_is_not_there_is_not_named(self):
        """the path can be the secret itself, put in place of its file"""
        with self.assertRaises(OSError) as e:
            L.load_seal_key(self.sk.hex())
        self.assertNotIn(self.sk.hex()[:24], str(e.exception))

    def test_keygen_without_the_library(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        r = cra(d, "keygen", "--alg", L.SEAL_COMPOSITE, "k", without=True)
        self.assertEqual((r.returncode, "Traceback" in r.stderr, "cryptography>=48" in r.stderr, os.listdir(d)), (1, False, True, []), r.stderr)

    def test_every_spelling_of_a_secret_and_no_empty_one(self):
        from omega_cra_evol import cli
        key = b"\xfb\xff" * 16                                     # its base64 has "+" and "/": the url-safe form is another string
        with mock.patch.object(cli, "_ARGV", []), mock.patch.object(cli, "_say"):
            for form in (key.hex(), key.hex().upper(), base64.b64encode(key).decode(), base64.urlsafe_b64encode(key).decode()):
                cli._ARGV[:] = ["seal", "x" + form + "y"]
                with self.assertRaises(SystemExit) as e:
                    cli._refuse_if_argv_holds(key)
                self.assertEqual(e.exception.code, 2)
            cli._refuse_if_argv_holds("", b"", b"another")          # AWS credentials not set are "": in every argument

    def test_closed_form(self):
        """spec/SEAL_ALGORITHMS.md §6. Positive control: on 0.14.0 each of these verified"""
        c = self.chain()
        rec = {**{k: v for k, v in c.records[1].items() if k != "sig"}, "note": "x"}
        rec["sig"] = L._composite_sign(self.sk, c._msg(1, rec, rec["hash"]))                     # signed by the sealer
        self.assertEqual(self.errors(L.LongTermEvidence(D, [c.records[0], rec])), ["record 1: field not in the closed record: ['note']"])
        good = c.to_dict()
        self.assertEqual(self.errors(L.LongTermEvidence.from_dict({k: good[k] for k in ("evidence_digest", "records")})), [])
        for change in ({"format": "CRA-LTA-2"}, {"format": None}, {"note": 1}):
            with self.assertRaisesRegex(ValueError, "not a CRA-LTA-1 seal"):
                L.LongTermEvidence.from_dict({**good, **change})
        from omega_cra_evol import cli
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        for text, ok in (('{"a": 1}', True), ('{"a": 1, "a": 2}', False)):
            with open(os.path.join(d, "prev.json"), "w", encoding="ascii") as f:
                f.write(text)
            if ok:
                self.assertEqual(cli._load_json(os.path.join(d, "prev.json")), {"a": 1})
            else:
                self.assertRaises(ValueError, cli._load_json, os.path.join(d, "prev.json"))

    def test_closed_values(self):
        """spec/SEAL_ALGORITHMS.md §6: a known field with a value `seal` never writes, signed by the sealer. Positive
        control: on 0.14.0 and on ed64b11 each of these verified"""
        def why(**change):
            one, s = L.LongTermEvidence(D), L.Signer("ed25519")
            rec = {k: v for k, v in {**one.seal(s, T), **change}.items() if k != "sig" and v is not None}
            rec["sig"] = s.sign(one._msg(0, rec, rec["hash"]))
            return L.LongTermEvidence(D, [rec]).verify(T + 1)["reasons"]
        self.assertEqual(why(), [])
        for absent in ("ts_source", "ephemeral_key", "rehash"):
            self.assertEqual(why(**{absent: None}), [])
        self.assertEqual(why(ts_source="ots", token_b64="AAAA"), [])
        for k, values in (("t", ("nan", "inf", "-inf", "1_0.0", " 1.0", "10", "1e400")), ("ts_source", ("foo", ["asserted"], 1)),
                          ("token_b64", (7, ["x"])), ("anchor", ("cra-lta-time-anchor/2", 1)), ("ephemeral_key", ("no", 0)), ("rehash", (5, ["x"]))):
            for v in values:
                self.assertEqual(why(**{k: v}), [f"record 0: value not of the closed record: [{k!r}]"], v)
        for source in ("ots", "rfc3161"):
            self.assertEqual(why(ts_source=source), ["record 0: value not of the closed record: ['token_b64']"])

    def test_renew_needs_a_seal_to_renew(self):
        """until 0.14.0 a --renew file with null, {}, [] or a seal without records made a new chain of one record, exit 0"""
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        base = ["--ledger", "l.jsonl", "--product", "p", "--version", "1"]
        self.assertEqual(cra(d, "vuln", *base, "--id", "CVE-2026-1", "--aware", "2026-09-01T00:00:00Z").returncode, 0)
        ps = json.loads(cra(d, "pack", *base, "--out", "pack.json").stdout)["pack_sha3"]
        seal = json.loads(cra(d, "seal", *base, "--pack-sha3", ps).stdout)["seal"]
        with open(os.path.join(d, "l.jsonl"), "rb") as f:
            before = f.read()
        for prev in (None, {}, [], "", 0, False, [seal], {**seal, "records": []}, {"evidence_digest": ps}):
            with open(os.path.join(d, "prev.json"), "w", encoding="ascii") as f:
                json.dump(prev, f)
            self.assertEqual(cra(d, "seal", *base, "--pack-sha3", ps, "--renew", "prev.json").returncode, 1, prev)
        self.assertNotEqual(cra(d, "seal", *base, "--pack-sha3", ps, "--renew", "").returncode, 0)
        with open(os.path.join(d, "l.jsonl"), "rb") as f:
            self.assertEqual(f.read(), before)
        with open(os.path.join(d, "prev.json"), "w", encoding="ascii") as f:
            json.dump(seal, f)
        self.assertEqual(len(json.loads(cra(d, "seal", *base, "--pack-sha3", ps, "--renew", "prev.json").stdout)["seal"]["records"]), 2)


@unittest.skipUnless(HAVE_CRYPTO, "a seal is signed: cryptography needed")
class WriterClosed(unittest.TestCase):
    def test_seal_signs_nothing_that_verify_refuses(self):
        """spec/SEAL_ALGORITHMS.md §6. Positive control, measured on 18e8f62: `seal` signed `t` of nan or inf and a `rehash`
        that is not a string, and `verify` then refused its own record"""
        for kw in (dict(t=float("nan")), dict(t=float("inf")), dict(t=float("-inf")), dict(t="1e400"), dict(t="nan"),
                   dict(t=T, stronger_digest=5), dict(t=T, stronger_digest=["x"]), dict(t=T, stronger_digest=b"ab")):
            c = L.LongTermEvidence(D)
            with self.assertRaises(ValueError, msg=kw):
                c.seal(L.Signer("ed25519"), **kw)
            self.assertEqual(c.records, [], kw)
        for kw in (dict(t=T), dict(t="1"), dict(t=T, stronger_digest="cd" * 32), dict(t=T, stronger_digest=None), dict(t=T, stronger_digest="")):
            c = L.LongTermEvidence(D)
            c.seal(L.Signer("ed25519"), **kw)
            self.assertEqual(c.verify(T + 1)["reasons"], [], kw)

    def test_ed25519_key_and_signature_have_one_spelling(self):
        """lower-case hex for both: an upper-case key over the same bytes is another record, not the same one"""
        s = L.Signer("ed25519"); sig = s.sign(b"m")
        self.assertIs(L._ed_verify(s.pub, sig, b"m"), True)
        for pub, sg in ((s.pub.upper(), sig), (s.pub, sig.upper()), (s.pub[:-1] + "F", sig), (" " + s.pub[1:], sig)):
            self.assertIs(L._ed_verify(pub, sg, b"m"), False, (pub, sg))


if __name__ == "__main__":
    unittest.main()
