# SPDX-License-Identifier: AGPL-3.0-or-later
"""29/12/2026 — one spelling for a base64 value (spec/art14-filing/v0.1 §2, v0.3 §2, spec/TIME_ANCHOR.md §12).

Up to 0.17.0 `cra verify-attestation` and `cra seal --token-b64` took a last character whose unused bits are not zero.
- generative: for each length, every spelling of the last characters; an oracle that decodes nothing says which are canonical;
- a value without padding stays readable in a bare v0.1 / v0.2 envelope (a published vector), not in v0.3 nor in a bundle;
- a seal already written with such a token keeps its verdict and is listed."""
import base64, json, os, sys, time, unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from test_art14_v03_20261229 import HAVE_CRYPTO, HAVE_OPENSSL, V03  # noqa: E402
from local_tsa import LocalTsa  # noqa: E402

STD = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"


def canonical(s):
    """without decoding: the unused bits are the low 4 (2 characters in the last group) or 2 (3 characters)"""
    body = s.rstrip("=")
    unused = {0: 1, 2: 16, 3: 4}[len(body) % 4]
    return STD.index(body[-1]) % unused == 0


def spare(s):
    body = s.rstrip("=")
    return body[:-1] + STD[STD.index(body[-1]) + 1] + s[len(body):]


class TestDecoders(unittest.TestCase):
    def test_every_last_character(self):
        from omega_cra_evol.art14_attest import b64decode
        from omega_cra_evol.rfc3161_token import TokenRefused, decode_token
        n = [0, 0]
        for head in ("", "QUJD", "+/+/"):
            for group in ("A%s==", "AB%s=", "ABC%s"):
                for c in STD:
                    s = head + group % c
                    want = canonical(s)
                    n[want] += 1
                    for t in (s, s.rstrip("="), s.replace("+", "-").replace("/", "_"), s.rstrip("=").replace("+", "-").replace("/", "_")):
                        if want:
                            self.assertEqual(b64decode(t), base64.b64decode(s))
                        else:
                            with self.assertRaises(ValueError, msg=t):
                                b64decode(t)
                    for t, ok in ((s, want), (s + "\n", False), (s + "=", False), (" " + s, False), (s.rstrip("="), want and s[-1] != "=")):
                        if ok:
                            self.assertEqual(base64.b64encode(decode_token(t)).decode(), t)
                        else:
                            with self.assertRaises(TokenRefused, msg=t):
                                decode_token(t)
        self.assertEqual(n, [3 * (60 + 48), 3 * (4 + 16 + 64)])

    def test_mixed_alphabets(self):
        from omega_cra_evol.art14_attest import b64decode
        self.assertEqual(b64decode("+/+/"), b64decode("-_-_"))
        with self.assertRaises(ValueError):
            b64decode("+/-_")


@unittest.skipUnless(HAVE_CRYPTO and HAVE_OPENSSL, "cryptography and openssl needed")
class TestEnvelope(V03):
    def payload(self, version):
        """a payload whose base64 ends in '=' (a longer product version changes the length)"""
        from omega_cra_evol.art14_attest import build_statement
        kw = {"submission": self.nid} if version == "v0.3" else {}
        p = build_statement(self.drop, self.led, predicate=version, **kw)
        while len(p) % 3 != 1:
            p += b" "      # JSON whitespace: the statement is the same
        return p

    def setUp(self):
        super().setUp()
        self.nid = "SRP-2026-000123"

    def test_what_each_version_reads(self):
        from omega_cra_evol.sigstore_bundle import write_bundle

        def payload_of(f):
            return lambda e: dict(e, payload=f(e["payload"]))

        def sig_of(f):
            return lambda e: dict(e, signatures=[dict(e["signatures"][0], sig=f(e["signatures"][0]["sig"]))])

        def url(s):
            return s.replace("+", "-").replace("/", "_")

        def bare(s):
            return s.rstrip("=")
        for version in ("v0.1", "v0.2", "v0.3"):
            p = self.payload(version)
            for in_bundle in (False, True):
                strict = in_bundle or version == "v0.3"
                for where in (payload_of, sig_of):
                    for f, ok in ((str, True), (url, True), (bare, not strict), (spare, False), (lambda s: bare(spare(s)), False)):
                        def wrap(e):
                            e = where(f)(e)
                            return write_bundle(e, self.key[1]) if in_bundle else e
                        r = self.check(p, wrap=wrap)
                        with self.subTest(version=version, bundle=in_bundle, where=where.__name__, f=getattr(f, "__name__", "")):
                            self.assertEqual(r["verified"], ok, r["reasons"])
                            if not ok:
                                self.assertIn("base64", [x["code"] for x in r["reasons"]])


@unittest.skipUnless(HAVE_CRYPTO and HAVE_OPENSSL, "cryptography and openssl needed")
class TestSeal(unittest.TestCase):
    def test_written_only_in_one_spelling_and_an_old_seal_still_read(self):
        import tempfile
        from unittest import mock
        from omega_cra_evol import longterm, rfc3161_token
        from omega_cra_evol.longterm import LongTermEvidence
        with tempfile.TemporaryDirectory() as d:
            tsa = LocalTsa(os.path.join(d, "tsa"))
            from omega_cra_evol.time_anchor import make_timestamp_trust_fn
            signer = longterm.Signer("ed25519")
            for i in range(40):
                lte = LongTermEvidence("%064x" % i)
                tok = tsa.token(lte.anchor_imprint(signer, tsa_hash="sha256"))
                if tok.endswith("="):
                    break
                tsa = LocalTsa(os.path.join(d, "tsa%d" % i))      # another serial length or name changes the length
            self.assertTrue(tok.endswith("="))
            with self.assertRaisesRegex(rfc3161_token.TokenRefused, "canonical"):
                lte.seal(signer, None, "rfc3161", token_b64=spare(tok))
            self.assertEqual(lte.records, [])
            # what 0.17.0 did
            with mock.patch.object(rfc3161_token, "decode_token", lambda t: base64.b64decode(t, validate=True)):
                lte.seal(signer, None, "rfc3161", token_b64=spare(tok))
            r = lte.verify(time.time(), timestamp_trust_fn=make_timestamp_trust_fn(lte, [tsa.ca]))
            self.assertEqual((r["ok"], r["token_b64_not_canonical"]), (True, [0]), r)
            lte.records[0]["token_b64"] = tok                      # respelled after the seal
            self.assertFalse(lte.verify(time.time())["ok"])
            lte.records.clear()
            lte.seal(signer, None, "rfc3161", token_b64=tok)
            r = lte.verify(time.time(), timestamp_trust_fn=make_timestamp_trust_fn(lte, [tsa.ca]))
            self.assertTrue(r["ok"], r)
            self.assertNotIn("token_b64_not_canonical", json.dumps(r))

    def test_ots(self):
        from omega_cra_evol.rfc3161_token import OTS_MAGIC, TokenRefused, check_token
        tok = base64.b64encode(OTS_MAGIC + b"x" * (3 - len(OTS_MAGIC) % 3 + 1)).decode()
        self.assertTrue(tok.endswith("="))
        check_token("ots", tok, "0" * 64)
        with self.assertRaises(TokenRefused):
            check_token("ots", spare(tok), "0" * 64)


if __name__ == "__main__":
    unittest.main()
