# SPDX-License-Identifier: AGPL-3.0-or-later
"""29/12/2026 — art14-filing v0.3 (spec/art14-filing/v0.3/README.md) and the Sigstore bundle (spec/SIGSTORE_BUNDLE.md).

- the submission recorded in the ledger and the fingerprints of its evidence are signed; the files themselves are in no
  output; the receipt says that they do not prove a receipt by ENISA, and that a time not checked is not verified;
- each rule of v0.3 §2-§3 and of the bundle §3 is refused with its own code, the statement as written being accepted;
- generative: at every level of what is new, an unknown key, a missing key and every other JSON type;
- without --submission nothing changes: v0.2, the bare envelope."""
import base64, copy, hashlib, importlib.util, json, os, sys, unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from test_srp_submission_20261229 import EW, NID, Base, cli  # noqa: E402
from local_tsa import HAVE_OPENSSL, LocalTsa  # noqa: E402
from omega_cra_evol import EvidenceLocker  # noqa: E402

HAVE_CRYPTO = importlib.util.find_spec("cryptography") is not None
MARK = b"Mario Rossi, mario@example.org, details of the vulnerability"
PNG, PDF, MAIL = b"\x89PNG\r\n\x1a\n" + MARK, b"%PDF-1.7\n" + MARK, b"Received: from x\r\nSubject: y\r\n\r\n" + MARK
OTHER = (None, True, 7, "x", [], ["x"], [7], {}, {"x": 1})


@unittest.skipUnless(HAVE_CRYPTO and HAVE_OPENSSL, "cryptography and openssl needed")
class V03(Base):
    @classmethod
    def setUpClass(cls):
        import tempfile
        cls._t = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls._t.cleanup)
        cls.tsa = LocalTsa(os.path.join(cls._t.name, "a"))
        cls.other_tsa = LocalTsa(os.path.join(cls._t.name, "b"))

    def setUp(self):
        super().setUp()
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
        sk = Ed25519PrivateKey.generate()
        self.key = (sk, sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex())
        self.trust = {"psirt": self.key[1]}
        self.drop = self.notice()
        self.submit(self.drop)

    def file(self, name, body):
        p = os.path.join(self.d, name)
        with open(p, "wb") as f:
            f.write(body)
        return p

    def evidence(self, kind, name, body, tsa=None, token_of=None):
        tok = (tsa or self.tsa).token(hashlib.sha256(body if token_of is None else token_of).hexdigest())
        return kind, self.file(name, body), self.file(name + ".tsr", base64.b64decode(tok))

    def build(self, evidence=None, **kw):
        from omega_cra_evol.art14_attest import build_statement
        a = {"predicate": "v0.3", "submission": NID, "evidence": evidence}
        a.update(kw)
        return build_statement(self.drop, self.led, **a)

    def check(self, payload, wrap=None, **kw):
        """the receipt for a payload (bytes, or a statement to encode), signed by the trusted key"""
        from omega_cra_evol.art14_attest import sign_envelope, verify_envelope
        if not isinstance(payload, bytes):
            payload = json.dumps(payload).encode()
        env = sign_envelope(payload, self.key, "psirt")
        p = self.file("env.json", json.dumps(wrap(env) if wrap else env).encode())
        return verify_envelope(p, self.trust, **kw)

    def reasons(self, *a, **kw):
        r = self.check(*a, **kw)
        self.assertEqual(r["verified"], not r["reasons"])
        return sorted({x["code"] for x in r["reasons"]})


class TestStatement(V03):
    def test_signed_submission_and_evidence(self):
        ev = [self.evidence("screenshot", "s.png", PNG), self.evidence("pdf", "p.pdf", PDF), self.evidence("email", "m.eml", MAIL)]
        payload = self.build(ev)
        pr = json.loads(payload)["predicate"]
        self.assertEqual(pr["submission"], {
            "entryIndex": 1, "entryHash": list(self.lk.ledger.entries())[1]["self_hash"], "notificationId": NID, "submittedAt": EW,
            "reporterRole": "manufacturer", "csirt": "IT", "csirtBasis": "main_establishment_decisions", "platformVersion": "1.6",
            "legalDeadlineAt": "2026-12-02T08:00:00Z", "portalCounterAt": "2026-12-03T10:00:00Z"})
        self.assertIsNone(pr["filing"])
        r = self.check(payload, drop_path=self.drop, ledger_path=self.led, evidence_paths=[ev[0][1], ev[2][1]], tsa_certs=[self.tsa.ca])
        self.assertEqual(r["reasons"], [])
        self.assertTrue(r["verified"])
        self.assertTrue(r["predicate_type"].endswith("/v0.3"))
        self.assertEqual([(e["kind"], e["time_result"], e["file_result"]) for e in r["submission_evidence"]],
                         [("screenshot", "verified", "matched"), ("pdf", "verified", "not compared"), ("email", "verified", "matched")])
        self.assertEqual((r["submission"]["ledger"], r["submission"]["status_in_ledger"]), ("PASS", None))
        self.assertIn("not a proof that ENISA or a CSIRT received anything", r["scope"])

    def test_a_time_not_checked_is_said(self):
        r = self.check(self.build([self.evidence("pdf", "p.pdf", PDF, tsa=self.other_tsa)]))
        self.assertTrue(r["verified"], r["reasons"])
        self.assertEqual(r["submission_evidence"][0]["time_result"], "not verified (give --tsa-cert)")
        self.assertEqual(r["submission"]["ledger"], "not_evaluated")

    def test_the_file_is_nowhere(self):
        payload = self.build([self.evidence("screenshot", "secret-name.png", PNG)])
        with open(self.led, "rb") as f:
            ledger = f.read()
        for where in (payload, ledger, json.dumps(self.check(payload)).encode()):
            for needle in (b"mario", base64.b64encode(PNG)[:40], PNG.hex().encode()[:40], b"secret-name"):
                self.assertNotIn(needle, where)

    def test_refused_by_the_checks_that_were_asked(self):
        e = self.evidence("pdf", "p.pdf", PDF)
        with_ev, without = self.build([e]), self.build()
        self.assertEqual(self.reasons(with_ev, evidence_paths=[e[1]], tsa_certs=[self.tsa.ca]), [])     # the control
        self.assertEqual(self.reasons(with_ev, evidence_paths=[self.file("x", PDF + b".")]), ["evidence_mismatch"])
        self.assertEqual(self.reasons(with_ev, evidence_paths=[os.path.join(self.d, "absent")]), ["evidence_mismatch"])
        self.assertEqual(self.reasons(with_ev, tsa_certs=[self.other_tsa.ca]), ["evidence_timestamp"])
        self.assertEqual(self.reasons(without, tsa_certs=[self.tsa.ca]), ["evidence_absent"])
        self.assertEqual(self.reasons(without, evidence_paths=[e[1]]), ["evidence_absent"])
        # two defects together: both are said
        self.assertEqual(self.reasons(with_ev, evidence_paths=[self.file("x", b"y")], tsa_certs=[self.other_tsa.ca]),
                         ["evidence_mismatch", "evidence_timestamp"])

    def test_a_token_altered_in_its_signature(self):
        st = json.loads(self.build([self.evidence("pdf", "p.pdf", PDF)]))
        e = st["predicate"]["submissionEvidence"][0]
        raw = bytearray(base64.b64decode(e["rfc3161"]))
        raw[-1] ^= 1
        e["rfc3161"] = base64.b64encode(bytes(raw)).decode()
        self.assertEqual(self.reasons(st, tsa_certs=[self.tsa.ca]), ["evidence_timestamp"])

    def test_openssl_missing_is_not_a_verdict(self):
        from unittest import mock
        from omega_cra_evol import time_anchor
        payload = self.build([self.evidence("pdf", "p.pdf", PDF)])
        with mock.patch.object(time_anchor, "which_absolute", return_value=None):
            r = self.check(payload, tsa_certs=[self.tsa.ca])
        self.assertEqual(([x["code"] for x in r["reasons"]], r["assessed"], r["verified"]), (["not_checkable"], False, False))

    def test_rule_6(self):
        lk2 = EvidenceLocker(self.led, "acme", "1.0")
        good = json.loads(self.build())
        self.assertEqual(self.reasons(good, ledger_path=self.led), [])
        other = {"entryIndex": 0, "entryHash": "0" * 64, "notificationId": "X", "submittedAt": "2026-12-01T10:00:01Z",
                 "reporterRole": "open_source_steward", "csirt": "FR", "csirtBasis": "users", "platformVersion": None, "portalCounterAt": None}
        for k, v in other.items():
            st = copy.deepcopy(good)
            st["predicate"]["submission"][k] = v
            with self.subTest(k):
                self.assertEqual(self.reasons(st), [], "without the ledger it is a declaration")
                self.assertEqual(self.reasons(st, ledger_path=self.led), ["rule6"])
        st = copy.deepcopy(good)
        st["predicate"]["submission"]["entryIndex"] = 99
        self.assertEqual(self.reasons(st, ledger_path=self.led), ["rule6"])
        # the submission of another notice of the same product
        from omega_cra_evol.art14_attest import build_statement
        drop2 = self.notice(generated="2026-12-01T09:30:00+00:00")
        self.submit(drop2, nid="OTHER", lk=lk2)
        second = json.loads(build_statement(drop2, self.led, predicate="v0.3", submission="OTHER"))
        self.assertEqual(self.reasons(second, ledger_path=self.led), [])
        st = copy.deepcopy(good)
        st["predicate"]["submission"] = second["predicate"]["submission"]
        self.assertEqual(self.reasons(st, ledger_path=self.led), ["rule6"])

    def test_rule_6_on_what_the_entry_is(self):
        from omega_cra_evol.canonical import sha3_hex
        good = json.loads(self.build())

        def claim(e, **pred):
            from omega_cra_evol.art14_attest import _submission_fields
            st = copy.deepcopy(good)
            st["predicate"].update(pred)
            st["predicate"]["submission"].update(_submission_fields(e) if "legal" in e["data"] else {"entryIndex": e["idx"], "entryHash": e["self_hash"]})
            return st
        entries = list(self.lk.ledger.entries())
        self.assertEqual(self.reasons(claim(entries[1]), ledger_path=self.led), [])
        self.assertEqual(self.reasons(claim(entries[0]), ledger_path=self.led), ["rule6"])          # the notice itself
        self.assertEqual(self.reasons(claim(entries[1], product={"id": "other", "version": "1.0"}), ledger_path=self.led), ["product", "rule6"])
        # an entry with a right record_sha3 and a derived value that does not follow
        d = {k: v for k, v in copy.deepcopy(entries[1]["data"]).items() if k != "record_sha3"}
        d["portal_counter"]["legal_minus_portal_seconds"] = 0
        self.lk.ledger.append(dict(d, record_sha3=sha3_hex(d)))
        self.assertEqual(self.reasons(claim(list(self.lk.ledger.entries())[2]), ledger_path=self.led), ["rule6"])

    def test_the_right_record_among_others(self):
        from omega_cra_evol.srp_submission import csirt_status
        csirt_status(self.lk, NID, "valid", "2026-12-02T10:00:00Z")
        self.submit(self.notice("notification", generated="2026-12-03T08:00:00+00:00"), "2026-12-03T09:00:00Z")
        other = EvidenceLocker(self.led, "another", "1.0")
        self.submit(self.notice(lk=other, generated="2026-12-01T09:40:00+00:00"), lk=other)
        csirt_status(other, NID, "closed", "2026-12-02T10:00:00Z")
        r = self.check(self.build(), ledger_path=self.led)
        self.assertEqual((r["reasons"], r["submission"]["declared"]["entryIndex"], r["submission"]["status_in_ledger"]), ([], 1, "valid"))

    def test_a_final_report_and_the_counter_the_portal_shows(self):
        self.drop = self.notice("final_report", generated="2026-12-20T08:00:00+00:00", corrective_available_date="2026-12-10T08:00:00Z")
        self.submit(self.drop, "2026-12-20T09:00:00Z")
        st = json.loads(self.build())["predicate"]
        self.assertEqual((st["deadlineAt"], st["submission"]["legalDeadlineAt"], st["submission"]["portalCounterAt"]), (None, "2026-12-24T08:00:00Z", None))
        self.assertEqual(self.reasons(self.build(), ledger_path=self.led, drop_path=self.drop), [])
        self.drop = self.notice(generated="2026-12-01T09:50:00+00:00")
        self.submit(self.drop, nid="N2", portal_counter="2026-12-03T10:00:30Z")
        self.assertEqual(json.loads(self.build(submission="N2"))["predicate"]["submission"]["portalCounterAt"], "2026-12-03T10:00:30Z")

    def test_an_imported_notice_keeps_its_filing(self):
        st = json.loads(self.build())
        st["predicate"]["source"].update(tool="sbomify")
        st["predicate"]["filing"] = {"declaredBy": "sbomify", "srpReference": "r", "filedAt": EW, "filedBy": "x"}
        self.assertEqual(self.reasons(st), [])

    def test_a_signature_that_is_not_an_object_beside_a_good_one(self):
        self.assertEqual(self.reasons(self.build(), wrap=lambda e: dict(e, signatures=e["signatures"] + [7])), ["envelope_malformed"])
        self.assertEqual(self.reasons(self.build(), wrap=lambda e: dict(e, signatures=e["signatures"] + [{"sig": 7}])), ["envelope_malformed"])

    def test_a_status_recorded_later_is_shown(self):
        from omega_cra_evol.srp_submission import csirt_status
        payload = self.build()
        csirt_status(self.lk, NID, "valid", "2026-12-02T10:00:00Z")
        csirt_status(self.lk, NID, "invalid", "2026-12-03T10:00:00Z")
        r = self.check(payload, ledger_path=self.led)
        self.assertTrue(r["verified"], r["reasons"])
        self.assertEqual(r["submission"]["status_in_ledger"], "invalid")

    def test_each_rule_has_its_code(self):
        good = json.loads(self.build([self.evidence("pdf", "p.pdf", PDF)]))
        ev = good["predicate"]["submissionEvidence"][0]
        tok_other = self.tsa.token("ab" * 32)
        filing = {"declaredBy": "cra-evidence", "srpReference": "r", "filedAt": EW, "filedBy": "x"}

        def sub(**kw):
            return lambda p: p["submission"].update(kw)

        def one(**kw):
            return lambda p: p["submissionEvidence"][0].update(kw)
        cases = [
            ("predicate_identifier", sub(notificationId="")), ("predicate_identifier", sub(notificationId=" x")),
            ("predicate_enum", sub(csirt="EL")), ("predicate_enum", sub(csirt="US")), ("predicate_enum", sub(reporterRole="importer")),
            ("predicate_enum", sub(csirtBasis="")), ("predicate_type_error", sub(platformVersion="latest")),
            ("predicate_timestamp", sub(submittedAt="2026-12-01")), ("predicate_type_error", sub(entryHash="A" * 64)),
            ("predicate_type_error", sub(entryIndex=-1)), ("predicate_type_error", sub(entryIndex=True)),
            ("deadline", sub(legalDeadlineAt=None)), ("deadline", sub(legalDeadlineAt="2026-12-03T10:00:00Z")),
            ("rule4", sub(submittedAt="2026-11-30T08:00:00Z")),
            ("rule4", lambda p: p.update(attestedAt="2026-12-01T09:00:00Z", submissionEvidence=[ev]) or p.pop("submissionEvidence")),
            ("predicate_rule", lambda p: p.update(filing=filing)), ("predicate_missing_key", lambda p: p.pop("submission")),
            ("predicate_rule", lambda p: p.update(submissionEvidence=[])), ("predicate_rule", lambda p: p.update(submissionEvidence=[ev, ev])),
            ("predicate_rule", lambda p: p.update(submissionEvidence=[ev] * 17)), ("predicate_enum", one(kind="photo")),
            ("predicate_type_error", one(sha256=ev["sha256"].upper())), ("evidence_token", one(sha256="0" * 64)),
            ("evidence_token", one(rfc3161=tok_other)), ("evidence_token", one(rfc3161="")), ("evidence_token", one(rfc3161="AAAA")),
            ("evidence_token", one(rfc3161=ev["rfc3161"] + "\n")), ("evidence_token", one(rfc3161="A" * 65540)),
            ("evidence_time", lambda p: p.update(attestedAt="2026-12-02T09:00:00Z")),
        ]
        self.assertEqual(self.reasons(good), [])
        for i, (code, change) in enumerate(cases):
            st = copy.deepcopy(good)
            change(st["predicate"])
            with self.subTest(i=i, code=code):
                self.assertEqual(self.reasons(st), [code])

    def test_a_time_stamp_older_than_the_submission(self):
        import time
        now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + 3600))
        good = json.loads(self.build([self.evidence("pdf", "p.pdf", PDF)]))
        good["predicate"]["submission"]["submittedAt"] = good["predicate"]["attestedAt"] = now
        self.assertEqual(self.reasons(good), ["evidence_time"])

    def test_generative_closed_at_every_level(self):
        good = json.loads(self.build([self.evidence("pdf", "p.pdf", PDF)]))
        n = 0
        for path in (("submission",), ("submissionEvidence", 0)):
            def at(st):
                o = st["predicate"]
                for k in path:
                    o = o[k]
                return o
            for name in ("zz", "Kind", ""):
                st = copy.deepcopy(good)
                at(st)[name] = 1
                self.assertEqual(self.reasons(st), ["predicate_unknown_key"])
                n += 1
            for k, was in at(good).items():
                st = copy.deepcopy(good)
                del at(st)[k]
                self.assertEqual(self.reasons(st), ["predicate_missing_key"], k)
                for v in OTHER:
                    if type(v) is type(was) or (v is None and k in ("platformVersion", "portalCounterAt")):
                        continue
                    st = copy.deepcopy(good)
                    at(st)[k] = v
                    self.assertFalse(self.check(st)["verified"], (k, v))
                    n += 1
        for k in ("submission", "submissionEvidence"):
            for v in OTHER:
                st = copy.deepcopy(good)
                st["predicate"][k] = v
                self.assertFalse(self.check(st)["verified"], (k, v))
                n += 1
        self.assertGreater(n, 90)

    def test_v02_does_not_know_the_new_keys(self):
        from omega_cra_evol.art14_attest import TYPE_URI_V02
        st = json.loads(self.build())
        st["predicateType"] = TYPE_URI_V02
        self.assertEqual(self.reasons(st), ["predicate_unknown_key"])

    def test_the_producer_refuses(self):
        from omega_cra_evol.art14_attest import AttestRefused
        ok = self.evidence("pdf", "p.pdf", PDF)
        self.build([ok])
        filing = {"srp_reference": "r", "filed_at": EW, "filed_by": "x"}
        for name, kw in (("wrong kind of file", {"evidence": [self.evidence("screenshot", "a", PDF)]}),
                         ("wrong kind of file", {"evidence": [self.evidence("email", "b", PNG)]}),
                         ("unknown kind", {"evidence": [("photo",) + ok[1:]]}),
                         ("token of another file", {"evidence": [self.evidence("pdf", "c", PDF, token_of=b"other")]}),
                         ("no token", {"evidence": [("pdf", ok[1], ok[1])]}),
                         ("same file twice", {"evidence": [ok, ok]}),
                         ("not recorded", {"submission": "NOPE"}),
                         ("no submission", {"submission": None}),
                         ("no submission", {"submission": None, "predicate": "v0.2", "evidence": [ok]}),
                         ("not v0.3", {"predicate": "v0.2"}), ("filing too", {"filing": filing})):
            said = {"no submission": "go together|give --submission", "not v0.3": "go together", "filing too": "the submission says it"}.get(name, "")
            with self.subTest(name), self.assertRaisesRegex(AttestRefused, said):
                self.build(**kw)


class TestBundle(V03):
    def wrap(self, env):
        from omega_cra_evol.sigstore_bundle import write_bundle
        return write_bundle(env, self.key[1])

    def test_written_and_read(self):
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
        got = []
        r = self.check(self.build(), wrap=lambda e: got.append(self.wrap(e)) or got[0], drop_path=self.drop, ledger_path=self.led)
        self.assertEqual((r["verified"], r["reasons"], r["trusted_by"]), (True, [], ["psirt"]))
        b = got[0]
        der = self.key[0].public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
        self.assertEqual(b["verificationMaterial"], {"publicKey": {"hint": base64.b64encode(hashlib.sha256(der).digest()).decode()}})
        self.assertEqual(sorted(b["dsseEnvelope"]["signatures"][0]), ["sig"], "cosign 3.1.7 refuses a bundle whose signature has a keyid")
        self.assertEqual(r["bundle"], {"media_type": "application/vnd.dev.sigstore.bundle.v0.3+json", "not_evaluated": [],
                                       "hint": b["verificationMaterial"]["publicKey"]["hint"]})

    def test_a_log_entry_is_said_not_evaluated(self):
        def w(e):
            b = self.wrap(e)
            b["verificationMaterial"].update(tlogEntries=[{"logIndex": "1"}], timestampVerificationData={"rfc3161Timestamps": [{}]})
            return b
        r = self.check(self.build(), wrap=w)
        self.assertTrue(r["verified"], r["reasons"])
        self.assertEqual(r["bundle"]["not_evaluated"], ["tlogEntries", "timestampVerificationData"])

    def test_each_rule_has_its_code(self):
        def top(**kw):
            return lambda b: b.update(kw)

        def vm(**kw):
            return lambda b: b["verificationMaterial"].update(kw)
        old = "application/vnd.dev.sigstore.bundle+json;version=0.%d"
        cases = [([], lambda b: None), ([], top(mediaType=old % 3)), ([], lambda b: b["verificationMaterial"].update(publicKey={})),
                 (["bundle_media_type"], top(mediaType=old % 2)), (["bundle_media_type"], lambda b: b.pop("mediaType")),
                 (["bundle_media_type"], top(mediaType=["x"])), (["bundle_media_type"], top(mediaType={})),
                 (["bundle_unknown_key"], top(x=1)), (["bundle_unknown_key"], vm(public_key={})),
                 (["bundle_unknown_key"], lambda b: b["verificationMaterial"]["publicKey"].update(x=1)),
                 (["bundle_unknown_key"], lambda b: b.update(dsse_envelope=b.pop("dsseEnvelope"))),
                 (["bundle_content"], lambda b: b.update(messageSignature=b.pop("dsseEnvelope"))),
                 (["bundle_content"], top(messageSignature={})),
                 (["bundle_certificate"], vm(certificate={"rawBytes": "AA=="})), (["bundle_certificate"], vm(x509CertificateChain={})),
                 (["bundle_malformed"], lambda b: b.pop("verificationMaterial")), (["bundle_malformed"], lambda b: b.pop("dsseEnvelope")),
                 (["bundle_malformed"], lambda b: b["verificationMaterial"].pop("publicKey")),
                 (["bundle_malformed"], vm(publicKey={"hint": 1})), (["bundle_malformed"], vm(publicKey={"hint": None})),
                 (["bundle_malformed"], vm(tlogEntries={})), (["bundle_malformed"], vm(timestampVerificationData=[])),
                 (["bundle_signatures"], lambda b: b["dsseEnvelope"].update(signatures=[])),
                 (["bundle_signatures"], lambda b: b["dsseEnvelope"]["signatures"].append(b["dsseEnvelope"]["signatures"][0])),
                 (["bundle_hint"], lambda b: b["dsseEnvelope"]["signatures"][0].update(keyid="psirt")),
                 ([], lambda b: b["dsseEnvelope"]["signatures"][0].update(keyid=b["verificationMaterial"]["publicKey"]["hint"])),
                 ([], lambda b: (b["verificationMaterial"]["publicKey"].clear(), b["dsseEnvelope"]["signatures"][0].update(keyid="psirt"))),
                 (["envelope_malformed"], lambda b: b["dsseEnvelope"].pop("payload")),
                 (["envelope_malformed"], lambda b: b.clear()),
                 (["not_trusted", "signature_failed"], lambda b: b["dsseEnvelope"]["signatures"][0].update(sig=base64.b64encode(bytes(64)).decode())),
                 # two defects: each is said, and none hides the other
                 (["bundle_certificate", "bundle_media_type", "bundle_unknown_key"], lambda b: (b.update(mediaType="", x=1), vm(certificate={})(b)))]
        payload = self.build()
        for i, (codes, change) in enumerate(cases):
            def w(e):
                b = self.wrap(e)
                change(b)
                return b
            with self.subTest(i=i, codes=codes):
                self.assertEqual(self.reasons(payload, wrap=w), codes)

    def test_generative_types_and_a_bundle_around_a_payload(self):
        payload = self.build()
        n = 0
        for path in ((), ("verificationMaterial",), ("verificationMaterial", "publicKey"), ("dsseEnvelope",)):
            keys = {(): ("mediaType", "verificationMaterial", "dsseEnvelope"), ("verificationMaterial",): ("publicKey",),
                    ("verificationMaterial", "publicKey"): ("hint",), ("dsseEnvelope",): ("payload", "payloadType", "signatures")}[path]
            for k in keys:
                for v in OTHER:
                    if v == {} and k == "publicKey":      # a key without a hint: the format allows it
                        continue

                    def w(e):
                        b = o = self.wrap(e)
                        for x in path:
                            o = o[x]
                        o[k] = v
                        return b
                    # a hint is shown and chooses no key: another text is only another text
                    self.assertEqual(self.check(payload, wrap=w)["verified"], k == "hint" and type(v) is str, (path, k, v))
                    n += 1
        self.assertGreater(n, 50)

    def test_a_bundle_key_inside_a_bare_envelope_is_listed(self):
        r = self.check(self.build(), wrap=lambda e: dict(e, mediaType="x"))
        self.assertTrue(r["verified"])
        self.assertEqual(r["envelope_unrecognized"], ["mediaType"])
        self.assertNotIn("bundle", r)


class TestCommands(V03):
    def setUp(self):
        super().setUp()
        self.k = os.path.join(self.d, "k.key")
        rc, out, err = cli("keygen", self.k)
        self.assertEqual(rc, 0, err)
        self.ts = self.file("trust.json", json.dumps({"psirt": json.loads(out)["public_key_hex"]}).encode())
        self.out = os.path.join(self.d, "att.json")
        self.attest = ["attest", self.drop, "--ledger", self.led, "--key", self.k, "--signer-id", "psirt", "--out", self.out]

    def verify(self, *more):
        rc, out, err = cli("verify-attestation", self.out, "--trust-store", self.ts, *more)
        return rc, json.loads(out) if out.startswith("{") else out, err

    def test_attest_and_verify(self):
        e = self.evidence("pdf", "p.pdf", PDF)
        rc, out, err = cli(*self.attest, "--submission", NID, "--evidence", *e, "--format", "sigstore-bundle")
        self.assertEqual(rc, 0, out + err)
        rc, r, err = self.verify("--ledger", self.led, "--drop", self.drop, "--evidence", e[1], "--tsa-cert", self.tsa.ca)
        self.assertEqual((rc, r["verified"], r["bundle"]["not_evaluated"]), (0, True, []), err)
        self.assertEqual(r["submission_evidence"][0]["time_result"], "verified")
        rc, r, err = self.verify("--evidence", self.drop)
        self.assertEqual((rc, r["reasons"][0]["code"]), (1, "evidence_mismatch"))
        self.assertEqual(self.verify("--tsa-cert", self.drop)[0], 2)

    def test_without_a_submission_nothing_changes(self):
        self.assertEqual(cli(*self.attest)[0], 0)
        rc, r, _ = self.verify()
        self.assertEqual(rc, 0)
        self.assertTrue(r["predicate_type"].endswith("/v0.2"))
        for k in ("bundle", "submission", "submission_evidence"):
            self.assertNotIn(k, r)

    def test_options_that_do_not_go_together(self):
        e = self.evidence("pdf", "p.pdf", PDF)
        for more in (["--evidence", *e], ["--predicate", "v0.3"], ["--predicate", "v0.2", "--submission", NID],
                     ["--submission", NID, "--filed-at", EW]):
            rc, _, err = cli(*self.attest, *more)
            self.assertEqual(rc, 2, more)
            self.assertFalse(os.path.exists(self.out), more)


if __name__ == "__main__":
    unittest.main()
