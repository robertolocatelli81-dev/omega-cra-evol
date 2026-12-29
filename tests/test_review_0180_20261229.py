# SPDX-License-Identifier: AGPL-3.0-or-later
"""29/12/2026 (review of 0.18.0) — what the tests of the day did not hold: each case here was a line that could be changed
with every test green (mechanical mutants on the added lines).

- v0.3: a WebP screenshot and a header with a digit are of their kinds; 16 pieces of evidence and not 17; a token of 65 536
  characters and not one more; a submission at the second of the awareness; the time of a token is in the receipt; an entry
  index at the end of the ledger, or of another event, is rule 6 and not a crash;
- the record: the bound of an integer, an unreadable drop file, a counter the portal shows for a moment still to come,
  the edges of the two tolerances, a record whose deadlines cannot be computed;
- the command line: an event and each option it needs;
- the legal sources: the eight corrigenda by name, an answer broken half-way, the counts, the command."""
import base64, copy, hashlib, io, json, os, runpy, sys, unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from test_art14_v03_20261229 import HAVE_CRYPTO, MARK, PDF, V03  # noqa: E402
from test_srp_submission_20261229 import AWARE, EW, FR, NID, NT, Base, cli  # noqa: E402
from local_tsa import HAVE_OPENSSL  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))
import legal_sources as ls  # noqa: E402


def details(r, code):
    return [x["detail"] for x in r["reasons"] if x["code"] == code]


class Statement(V03):
    def test_kinds_by_their_first_bytes(self):
        from omega_cra_evol.art14_attest import AttestRefused
        self.build([self.evidence("screenshot", "s.webp", b"RIFF\x24\x00\x00\x00WEBPVP8 " + MARK),
                    self.evidence("email", "m.eml", b"X-Header2: v\r\n\r\n" + MARK)])
        for kind, body in (("screenshot", b"RIFF\x24\x00\x00\x00\x00WEBP"), ("screenshot", b"RIFF\x24\x00\x00WEBP"), ("email", b"X Header: v\r\n"),
                           ("pdf", b" %PDF-1.7")):
            with self.subTest(body=body), self.assertRaises(AttestRefused):
                self.build([self.evidence(kind, "f", body)])

    def test_an_unknown_predicate_is_said(self):
        from omega_cra_evol.art14_attest import AttestRefused, build_statement
        with self.assertRaisesRegex(AttestRefused, "v0.1, v0.2 or v0.3"):
            build_statement(self.drop, self.led, predicate="v0.9")

    def test_sixteen_pieces_of_evidence_and_a_token_of_65536_characters(self):
        st = json.loads(self.build([self.evidence("pdf", "p.pdf", PDF)]))
        ev = st["predicate"]["submissionEvidence"]
        for n, said in ((16, False), (17, True)):
            s = copy.deepcopy(st)
            s["predicate"]["submissionEvidence"] = ev * n
            self.assertEqual(any("1 to 16 entries" in d for d in details(self.check(s), "predicate_rule")), said, n)
        for n, said in ((65536, False), (65537, True)):
            s = copy.deepcopy(st)
            s["predicate"]["submissionEvidence"][0]["rfc3161"] = "A" * n
            r = self.check(s)
            self.assertFalse(r["verified"])
            self.assertEqual(any("longer than 65536 characters" in x["detail"] for x in r["reasons"]), said, n)

    def test_what_a_refusal_of_the_form_says(self):
        st = json.loads(self.build([self.evidence("pdf", "p.pdf", PDF)]))
        for k, v, said in (("sha256", "XYZ", "64 lower-case hex expected"), ("rfc3161", 7, "rfc3161: a string expected")):
            s = copy.deepcopy(st)
            s["predicate"]["submissionEvidence"][0][k] = v
            self.assertTrue(any(said in d for d in details(self.check(s), "predicate_type_error")), k)
        s = copy.deepcopy(st)
        s["predicate"]["submissionEvidence"][0]["kind"] = "k" * 50
        self.assertTrue(any(repr("k" * 40) + " is not one of" in d for d in details(self.check(s), "predicate_enum")))

    def test_the_time_of_the_token_is_in_the_receipt(self):
        from omega_cra_evol.rfc3161_token import gen_time_seconds, rfc3161_tstinfo
        st = json.loads(self.build([self.evidence("pdf", "p.pdf", PDF)]))
        gen = gen_time_seconds(rfc3161_tstinfo(base64.b64decode(st["predicate"]["submissionEvidence"][0]["rfc3161"]))[2])
        want = datetime.fromtimestamp(gen, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        self.assertEqual(self.check(st)["submission_evidence"][0]["time"], want)

    def test_submitted_at_the_second_of_the_awareness(self):
        from omega_cra_evol.art14_attest import build_statement
        drop = self.notice(aware="2026-12-05T08:00:00Z", generated="2026-12-05T08:00:00+00:00")
        self.submit(drop, when="2026-12-05T08:00:00Z", nid="SAME")
        st = build_statement(drop, self.led, predicate="v0.3", submission="SAME")
        self.assertEqual(self.reasons(st, drop_path=drop, ledger_path=self.led), [])

    def test_rule_6_at_the_end_of_the_ledger_and_on_another_event(self):
        from omega_cra_evol.srp_submission import csirt_status
        csirt_status(self.lk, NID, "valid", FR)
        n = len(list(self.lk.ledger.entries()))
        good = json.loads(self.build())
        for idx, said in ((n, f"entryIndex {n}: the ledger has {n} entries"), (n - 1, f"entry {n - 1} is not a submitted record: csirt_status")):
            st = copy.deepcopy(good)
            st["predicate"]["submission"]["entryIndex"] = idx
            r = self.check(st, ledger_path=self.led)
            self.assertEqual(details(r, "rule6"), [said])
            self.assertEqual(r["submission"]["ledger"], "FAIL")


@unittest.skipUnless(HAVE_CRYPTO and HAVE_OPENSSL, "cryptography and openssl needed")
class Tokens(unittest.TestCase):
    def test_a_token_that_is_not_one_is_never_ok(self):
        from omega_cra_evol.time_anchor import check_file_token
        for t in ("AAAA", "", "!!!!", base64.b64encode(b"\x30\x03\x02\x01\x00").decode()):
            r = check_file_token(t, hashlib.sha256(b"x").hexdigest(), [])
            self.assertEqual((r["ok"], r["reason"]), (False, "token_malformed"), t)

    def test_a_seal_without_a_readable_token_is_not_called_respelled(self):
        from omega_cra_evol.longterm import _token_respelled
        for rec in ({}, {"token_b64": None}, {"token_b64": 7}, {"token_b64": "AAAA\n"}, {"token_b64": "AA AA"}, {"token_b64": "AAA"}):
            self.assertIs(_token_respelled(rec), False, rec)
        self.assertIs(_token_respelled({"token_b64": "AAB="}), True)       # the control: unused bits not zero
        self.assertIs(_token_respelled({"token_b64": "AAA="}), False)


class Record(Base):
    def test_the_bound_of_an_integer(self):
        from omega_cra_evol.srp_submission import _int
        self.assertEqual([_int(v) for v in (2 ** 53 - 1, -(2 ** 53 - 1), 2 ** 53, -(2 ** 53), True, 1.0)], [True, True, False, False, False, False])

    def test_a_drop_file_that_cannot_be_read(self):
        self.refused("drop_not_verified", self.submit, os.path.join(self.d, "absent"))
        self.refused("drop_not_verified", self.submit, self.d)

    def test_the_counter_of_the_portal_is_still_to_come(self):
        now = datetime.now(timezone.utc).replace(microsecond=0)
        z = lambda t: t.strftime("%Y-%m-%dT%H:%M:%SZ")   # noqa: E731
        drop = self.notice(aware=z(now - timedelta(hours=3)), generated=(now - timedelta(hours=2)).isoformat())
        r = self.submit(drop, when=z(now - timedelta(hours=1)), portal_counter=z(now + timedelta(hours=47)))
        self.assertEqual((self.codes(r), r["submission"]["portal_counter"]["shown_utc"]), ([], z(now + timedelta(hours=47))))
        self.refused("future", self.submit, self.notice("notification"), when=z(now + timedelta(hours=1)))   # the control: a submission is not

    def test_the_edges_of_the_two_tolerances(self):
        r = self.submit(self.notice(generated="2026-12-01T10:05:00+00:00"))                    # five minutes after: within the skew
        self.assertEqual(self.codes(r), [])
        r = self.submit(self.notice(generated="2026-12-01T10:05:01+00:00"), nid="B")
        self.assertEqual(self.codes(r), ["prepared_after_submission"])
        r = self.submit(self.notice(), nid="C", portal_counter="2026-12-03T10:00:59Z")         # 48 h after the early warning, and 59 s
        self.assertEqual(self.codes(r), [])
        r = self.submit(self.notice(), nid="D", portal_counter="2026-12-03T10:01:00Z")
        self.assertEqual(self.codes(r), ["portal_counter_differs"])

    def test_a_record_whose_deadlines_cannot_be_computed_is_not_written(self):
        from omega_cra_evol import srp_submission as S
        with mock.patch.object(S, "_rules", side_effect=OverflowError("date value out of range")):
            n = len(list(self.lk.ledger.entries()))
            with self.assertRaises(S.SubmissionRefused) as c:
                S.platform_unavailable(self.lk, AWARE, EW, EW, "IT")
            self.assertEqual((c.exception.code, len(list(self.lk.ledger.entries()))), ("form", n))
            self.assertIn("not computable", c.exception.detail)
        drop = self.notice()
        with mock.patch.object(S, "_clocks", side_effect=OverflowError("date value out of range")):
            self.refused("form", self.submit, drop)
        self.assertEqual(self.codes(self.submit(drop)), [])                             # the control


class CommandLine(Base):
    def test_an_event_and_each_option_it_needs(self):
        c = ["--ledger", self.led, "--product", "acme", "--version", "1.0"]
        drop = self.notice()
        rc, out, err = cli("submission")
        self.assertEqual((rc, out, "required" in err), (2, "", True), err)
        events = {"submitted": [drop, "--notification-id", NID, "--at", EW, "--role", "manufacturer", "--csirt", "IT", "--csirt-basis", "users"],
                  "platform-unavailable": ["--from", AWARE],
                  "information-request": ["--notification-id", NID, "--request-ref", "R", "--at", NT],
                  "information-provided": ["--notification-id", NID, "--request-ref", "R", "--at", FR],
                  "csirt-status": ["--notification-id", NID, "--status", "valid", "--at", FR]}
        for event, a in events.items():
            for i in [i for i, x in enumerate(a) if x.startswith("--")]:
                with self.subTest(event=event, without=a[i]):
                    rc, out, err = cli("submission", event, *c, *a[:i], *a[i + 2:])
                    self.assertEqual((rc, out), (2, ""), err)
                    self.assertIn(a[i], err)
        self.assertEqual(len(list(self.lk.ledger.entries())), 1)                        # the notice alone
        for event, a in events.items():                                                 # the control: with all of them, each is recorded
            rc, out, err = cli("submission", event, *c, *a)
            self.assertEqual(rc, 0, (event, out, err))


class LegalSources(unittest.TestCase):
    def test_the_eight_corrigenda_by_name(self):
        self.assertEqual(ls.CELLAR["resource_legal_corrects_resource_legal"], tuple("32024R2847R(0%d)" % n for n in (1, 2, 3, 4, 5, 6, 7, 8)))

    def test_an_answer_broken_half_way(self):
        good = {"p": {"value": ls._CDM + "resource_legal_amends_resource_legal"}, "c": {"value": "32025R0327"}}
        self.assertEqual(ls.cellar_state(json.dumps({"results": {"bindings": [good]}})), {"resource_legal_amends_resource_legal": {"32025R0327"}})
        for bad in ({"p": {"value": "x"}}, {"p": "x", "c": {"value": "y"}}, None, 7):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                ls.cellar_state(json.dumps({"results": {"bindings": [good, bad]}}))

    def test_ten_seconds_between_two_pages_of_one_host_whatever_their_paths(self):
        pages = {"a": ("https://one.example/x/1", r"v(\d)", "1"), "b": ("https://one.example/y/2", r"v(\d)", "1"),
                 "c": ("https://two.example/x/3", r"v(\d)", "1")}
        events = []

        def get(url):
            events.append(url)
            if url.startswith(ls.SPARQL):
                raise OSError("not asked in this test")
            return "<p>v1</p>"
        with mock.patch.object(ls, "PAGES", pages):
            ls.check(get, io.StringIO(), lambda s: events.append(s))
        self.assertEqual([e if isinstance(e, (int, float)) else e.rsplit("/", 1)[-1] for e in events[1:]], ["1", ls.CRAWL_DELAY, "2", "3"])

    def test_a_character_reference_is_read_as_its_character(self):
        self.assertEqual(ls.page_line("<p>Updated:&nbsp;17 November 2026 &amp; more</p>", r"Updated: (.+?) more"), "17 November 2026 &")

    def test_the_counts_and_the_command(self):
        def get(url):
            if url.startswith(ls.SPARQL):
                raise OSError("no network in this test")
            name = next(n for n, p in ls.PAGES.items() if p[0] == url)
            return "<p>Updated: 1 January 2031</p>" if name == "SRP FAQ" else ""
        out = io.StringIO()
        self.assertEqual(ls.check(get, out, lambda s: None), 1)
        self.assertIn("1 moved, %d not read" % len(ls.PAGES), out.getvalue())           # CELLAR and the three other pages
        path = os.path.join(ROOT, "scripts", "legal_sources.py")
        for argv, code in ((["x"], 2), (["x", "check", "more"], 2), (["x", "other"], 2), (["x", "check"], None)):
            with mock.patch("urllib.request.urlopen", side_effect=OSError("no network in this test")), mock.patch("time.sleep"), \
                    mock.patch.object(sys, "argv", argv), mock.patch("sys.stdout", new=io.StringIO()) as o, self.assertRaises(SystemExit) as c:
                runpy.run_path(path, run_name="__main__")
            if code == 2:
                self.assertEqual((c.exception.code, "ask CELLAR" in o.getvalue()), (2, True), argv)
            else:                                                                        # `check` runs: nothing read here, and it says so
                self.assertEqual(c.exception.code, 2, o.getvalue())
                self.assertIn("NOT READ: CELLAR", o.getvalue())


if __name__ == "__main__":
    unittest.main()
