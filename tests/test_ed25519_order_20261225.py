# SPDX-License-Identifier: AGPL-3.0-or-later
"""0.17.0: an Ed25519 signature that OpenSSL's cofactorless verify accepts is still refused when the key is of mixed order or
does not decode as RFC 8032 5.1.3 says, or when R is of small order: the pack signature in the four verifiers (Python; Node
when found; Go and Rust when CRA_VERIFY_GO / CRA_VERIFY_RUST name them), and in Python the ledger's signed tip, the long-term
seal, the art14 envelope and the Ed25519 half of a composite signature. Each case first checks that OpenSSL (through
`cryptography`) accepts the signature, so the refusal comes from the check; the twins are keys of the subgroup, of both square
roots and both signs of x, for the key and for R. Up to 0.16.0 the four verifiers passed the mixed-order keys and the small-order
R (their list held the 10 encodings of a point of small order)."""
import base64
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from omega_cra_evol import art14_attest, composite, longterm, signing  # noqa: E402
from omega_cra_evol._nucleo import ed25519_order as o  # noqa: E402
from omega_cra_evol.ledger import load_trust_store  # noqa: E402
from omega_cra_evol.locker import EvidenceLocker  # noqa: E402
from omega_cra_evol.verify_pack import verify_pack  # noqa: E402
from omega_cra_evol.vuln import VulnerabilityRecord  # noqa: E402

try:
    from cryptography.hazmat.primitives.asymmetric import ed25519
except ImportError:
    ed25519 = None

B = o.decode(bytes.fromhex("58" + "66" * 31))
T8 = o.decode(bytes.fromhex("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05"))   # a point of order 8
IDENTITY = bytes([1]) + bytes(31)
OTHERS = {k: v for k, v in (("node", shutil.which("node") and [shutil.which("node"), os.path.join(ROOT, "verifiers", "js", "cra-verify.mjs")]),
                            ("go", os.environ.get("CRA_VERIFY_GO") and [os.environ["CRA_VERIFY_GO"]]),
                            ("rust", os.environ.get("CRA_VERIFY_RUST") and [os.environ["CRA_VERIFY_RUST"]])) if v}


def h(*parts):
    return int.from_bytes(hashlib.sha512(b"".join(parts)).digest(), "little") % o.L


def sign(a, pub, msg, order=1, R=None):
    """a signature OpenSSL accepts under `pub` = [a]B + T with T of the given order (r such that the order divides k)"""
    r = 1
    while R is None and h(o.encode(o.scalar_mul(r, B)), pub, msg) % order:
        r += 1
    renc = R or o.encode(o.scalar_mul(r, B))
    return renc + (((0 if R else r) + h(renc, pub, msg) * a) % o.L).to_bytes(32, "little")


def other_root(enc):
    """True when decoding these 32 octets takes the second square root (RFC 8032 5.1.3 step 3)"""
    y = int.from_bytes(enc, "little") & ((1 << 255) - 1)
    u, v = (y * y - 1) % o.p, (o.d * y * y + 1) % o.p
    x = u * pow(v, 3, o.p) * pow(u * pow(v, 7, o.p), (o.p - 5) // 8, o.p) % o.p
    return v * x * x % o.p != u


A = 20261225
PUB = o.encode(o.scalar_mul(A, B))
# (name, public key, secret scalar, order of the key's point outside the subgroup, R, the reason of the core)
HOSTILE = [("mixed order, T8 * %d" % i, o.encode(o.add(o.scalar_mul(A, B), o.scalar_mul(i, T8))), A, 8 if i % 2 else (4 if i % 4 else 2),
            None, "mixed_order_key") for i in range(1, 8)]
HOSTILE += [("R of small order", PUB, A, 1, IDENTITY, "small_order_r")]
HOSTILE += [(name, (y | (s << 255)).to_bytes(32, "little"), 0, order, None, "key_not_decodable") for name, y, s, order in (
    ("identity, x = 0 with the sign bit set", 1, 1, 1), ("identity, y = p + 1", o.p + 1, 0, 1),
    ("order 4, y = p", o.p, 0, 4), ("order 4, y = p, the other x", o.p, 1, 4))]
HOSTILE += [("identity", IDENTITY, 0, 1, None, "small_order_key")]


@unittest.skipUnless(ed25519, "cryptography needed: the positive control is that OpenSSL accepts each signature")
class Ed25519Order(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="cra-ed25519-")
        self.addCleanup(shutil.rmtree, self.d, ignore_errors=True)

    def openssl_accepts(self, pub, sig, msg):
        ed25519.Ed25519PublicKey.from_public_bytes(pub).verify(sig, msg)   # raises when it does not

    def cases(self):
        for name, pub, a, order, R, why in HOSTILE:
            self.assertEqual(o.strict_problem(pub, sign(a, pub, b"m", order, R)), why, name)
            yield name, pub, lambda m, pub=pub, a=a, order=order, R=R: sign(a, pub, m, order, R)

    def twins(self):
        seen, n = set(), 0
        while len(seen) < 8:
            n += 1
            pub, R = (o.encode(o.scalar_mul(k, B)) for k in (A + n, 7 * n + 1))
            new = {("key", other_root(pub), pub[31] >> 7), ("R", other_root(R), R[31] >> 7)} - seen
            seen |= new
            if new:
                yield f"twin {n} {sorted(new)}", pub, lambda m, a=A + n, r=7 * n + 1, pub=pub, R=R: (
                    R + ((r + h(R, pub, m) * a) % o.L).to_bytes(32, "little"))

    def authenticity(self, pub, make):
        """of a pack whose sidecar carries `pub`, pinned in the trust store, and the signature make(message)"""
        d = tempfile.mkdtemp(dir=self.d)
        lk = EvidenceLocker(os.path.join(d, "l.jsonl"), "p", "1")
        lk.record_vulnerability(VulnerabilityRecord("p", "CVE-2026-1", True, "2026-09-01T00:00:00Z"))
        pack, trust = os.path.join(d, "p.json"), os.path.join(d, "trust.json")
        lk.evidence_pack(pack)
        signing.keygen(os.path.join(d, "k.key"))
        signing.sign_pack(pack, signing.load_key(os.path.join(d, "k.key")), "acme-ci")
        with open(signing.sidecar_path(pack), encoding="utf-8") as f:
            side = json.load(f)
        side.pop("fingerprint")
        side["public_key_hex"] = pub.hex()
        msg = signing.signed_payload(side)
        sig = make(msg)
        self.openssl_accepts(pub, sig, msg)
        side["signature_hex"] = sig.hex()
        with open(signing.sidecar_path(pack), "w", encoding="utf-8") as f:
            json.dump(side, f)
        with open(trust, "w", encoding="utf-8") as f:
            json.dump({"acme-ci": pub.hex()}, f)
        got = {"python": verify_pack(pack, None, load_trust_store(json.dumps({"acme-ci": pub.hex()})))}
        self.reason = signing.verify_pack_signature(pack, {"acme-ci": pub.hex()}).get("reason")
        for name, argv in OTHERS.items():
            got[name] = json.loads(subprocess.run(argv + [pack, "--trust-store", trust], capture_output=True, timeout=120).stdout.decode("utf-8"))
        return {k: v["authenticity"] for k, v in got.items()}

    def test_pack_signature_in_every_verifier(self):
        for name, pub, make in self.cases():
            self.assertEqual(self.authenticity(pub, make), dict.fromkeys(["python", *OTHERS], "FAIL"), name)
            self.assertEqual(self.reason, "signature_invalid", name)
        for name, pub, make in self.twins():
            self.assertEqual(self.authenticity(pub, make), dict.fromkeys(["python", *OTHERS], "trusted-signed"), name)

    def test_signed_tip_and_long_term_seal(self):
        def answers(pub, make):
            ts, ident, tip = "2026-12-25T00:00:00+00:00", "11" * 32, "22" * 32
            msg = signing.tip_payload(3, ident, tip, ts)
            sig = make(msg)
            self.openssl_accepts(pub, sig, msg)
            doc = {"kind": signing.TIP_KIND, "entries": 3, "ledger_id": ident, "tip_sha256": tip, "ts": ts, "signature_hex": sig.hex()}
            return signing.verify_tip(doc, pub.hex(), 3, ident, tip)["ok"], longterm._ed_verify(pub.hex(), sig.hex(), msg)
        for name, pub, make in self.cases():
            self.assertEqual(answers(pub, make), (False, False), name)
        for name, pub, make in self.twins():
            self.assertEqual(answers(pub, make), (True, True), name)

    def test_art14_envelope(self):
        def trusted(pub, make):
            payload = b"{}"
            msg = art14_attest.pae(art14_attest.PAYLOAD_TYPE, payload)
            sig = make(msg)
            self.openssl_accepts(pub, sig, msg)
            p = os.path.join(self.d, "e.json")
            with open(p, "w", encoding="utf-8") as f:
                json.dump({"payload": base64.b64encode(payload).decode(), "payloadType": art14_attest.PAYLOAD_TYPE,
                           "signatures": [{"keyid": "k", "sig": base64.b64encode(sig).decode()}]}, f)
            return art14_attest.verify_envelope(p, {"k": pub.hex()})["trusted"]
        for name, pub, make in self.cases():
            self.assertIs(trusted(pub, make), False, name)
        for name, pub, make in self.twins():
            self.assertIs(trusted(pub, make), True, name)

    def test_composite_ed25519_half(self):
        """id-MLDSA65-Ed25519-SHA512 is verified by composite.py and used by no seal"""
        try:
            from cryptography.hazmat.primitives.asymmetric import mldsa
            sk = mldsa.MLDSA65PrivateKey.from_seed_bytes(bytes(32))
        except Exception as e:  # noqa: BLE001 - ImportError or UnsupportedAlgorithm: no ML-DSA in this cryptography
            self.skipTest(f"no ML-DSA here: {type(e).__name__}")
        alg = "id-MLDSA65-Ed25519-SHA512"
        label = composite.ALGORITHMS[alg][1]
        mp = composite.m_prime(label, b"m")

        def answer(pub, make):
            self.openssl_accepts(pub, make(mp), mp)
            return composite.verify(alg, sk.public_key().public_bytes_raw() + pub, b"m", sk.sign(mp, label) + make(mp))
        for name, pub, make in self.cases():
            self.assertEqual(answer(pub, make)["stage"], "MALFORMED_KEY_OR_SIGNATURE", name)
        for name, pub, make in self.twins():
            self.assertIs(answer(pub, make)["ok"], True, name)

    def test_the_earlier_list_is_a_subset(self):
        for k in signing.WEAK_ED25519_KEYS:
            self.assertTrue(signing.weak_ed25519_key(k), k)
        self.assertEqual(len(signing.WEAK_ED25519_KEYS), 10)


if __name__ == "__main__":
    unittest.main()
