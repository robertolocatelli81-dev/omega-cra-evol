# SPDX-License-Identifier: AGPL-3.0-or-later
"""29/12/2026 — the record of a submission to ENISA's portal (spec/SRP_SUBMISSION.md), written before the code.

- the deadline of the law (72 h from awareness) and the counter of the portal (48 h from the early warning) are both
  recorded and never taken one for the other;
- each refusal of spec §4 has its own code and writes nothing; each finding is recorded and printed;
- generative: at every level of every event a new key, a missing key and every other JSON type is refused on reading,
  and so is a derived value that does not follow from the instants of the record (positive control: the record as
  written passes);
- `cra verify` recomputes the record_sha3 of this kind."""
import contextlib, copy, io, json, os, shutil, sys, tempfile, unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from omega_cra_evol import EvidenceLocker, verify_pack  # noqa: E402
from omega_cra_evol.canonical import sha3_hex  # noqa: E402
from omega_cra_evol.srp_notice import DryRunDrop, SRPNotice  # noqa: E402

AWARE = "2026-12-01T08:00:00Z"
EW, NT, FR = "2026-12-01T10:00:00Z", "2026-12-03T09:00:00Z", "2026-12-20T09:00:00Z"
NID = "SRP-2026-000123"


def cli(*argv):
    from omega_cra_evol.cli import main
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            rc = main(list(argv))
        except SystemExit as e:
            rc = e.code
    return rc, out.getvalue(), err.getvalue()


class Base(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, ignore_errors=True)
        self.led = os.path.join(self.d, "l.jsonl")
        self.lk = EvidenceLocker(self.led, "acme", "1.0")

    def notice(self, stage="early_warning", stream="vulnerability", aware=AWARE, generated="2026-12-01T09:00:00+00:00", lk=None, **fields):
        ew = {"title": "t", "awareness_datetime_utc": aware}
        f, prev = (ew, None) if stage == "early_warning" else ({}, ew if aware else None)
        f.update(fields)
        n = SRPNotice(stream=stream, stage=stage, fields=f, previous_fields=prev, generated_utc=generated)
        r = DryRunDrop(os.path.join(self.d, "drop")).prepare(n)
        (lk or self.lk).record_notice(n, r)
        return os.path.join(self.d, "drop", r["drop_file"])

    def submit(self, drop, when=EW, nid=NID, lk=None, **kw):
        from omega_cra_evol.srp_submission import submitted
        a = {"role": "manufacturer", "csirt": "IT", "csirt_basis": "main_establishment_decisions", "platform_version": "1.6"}
        a.update(kw)
        return submitted(lk or self.lk, drop, nid, when, **a)

    def refused(self, code, fn, *a, **kw):
        from omega_cra_evol.srp_submission import SubmissionRefused
        n = len(list(self.lk.ledger.entries()))
        with self.assertRaises(SubmissionRefused) as c:
            fn(*a, **kw)
        self.assertEqual(c.exception.code, code, str(c.exception))
        self.assertEqual(len(list(self.lk.ledger.entries())), n, "nothing is written")

    def codes(self, r):
        return sorted(f["code"] for f in r["findings"])


class TestSubmitted(Base):
    def test_law_and_portal_side_by_side(self):
        r = self.submit(self.notice())
        d = r["submission"]
        self.assertEqual(r["findings"], [])
        self.assertEqual(d["legal"], {"awareness_utc": AWARE, "corrective_available_utc": None, "notification_submitted_utc": None,
                                      "obligation": True, "deadline_utc": "2026-12-02T08:00:00Z", "late": False,
                                      "next_stage": "notification", "next_deadline_utc": "2026-12-04T08:00:00Z"})
        self.assertEqual(d["portal_counter"], {"for_stage": "notification", "computed_utc": "2026-12-03T10:00:00Z", "shown_utc": None,
                                               "legal_minus_portal_seconds": 22 * 3600})
        self.assertEqual(d["csirt"], {"country": "IT", "basis": "main_establishment_decisions"})
        self.assertEqual(d["notice"]["entry_idx"], 0)

    def test_late_is_measured_on_the_law_not_on_the_portal(self):
        self.submit(self.notice())
        between = "2026-12-03T20:00:00Z"      # after the counter of the portal (10:00), before the 72 h of the law
        r = self.submit(self.notice("notification"), between)
        self.assertIs(r["submission"]["legal"]["late"], False)
        self.assertNotIn("late", self.codes(r))
        r = self.submit(self.notice(), "2026-12-02T08:00:01Z", "OTHER-1")     # one second after the 24 h
        self.assertIs(r["submission"]["legal"]["late"], True)
        self.assertEqual(self.codes(r), ["late"])
        r = self.submit(self.notice(), "2026-12-02T08:00:00Z", "OTHER-2")     # the last instant is in time
        self.assertIs(r["submission"]["legal"]["late"], False)

    def test_counter_shown_by_the_portal(self):
        r = self.submit(self.notice(), portal_counter="2026-12-03T10:00:30Z")
        self.assertEqual(self.codes(r), [])
        r = self.submit(self.notice(), nid="B", portal_counter="2026-12-04T08:00:00Z")    # the logic ENISA announces
        self.assertEqual(self.codes(r), ["portal_counter_differs"])
        self.assertEqual(r["submission"]["portal_counter"]["legal_minus_portal_seconds"], 0)
        for v in (None, "1.7"):       # a version the FAQ was not read under: nothing is computed
            r = self.submit(self.notice(), nid=f"C{v}", platform_version=v)
            self.assertEqual(r["submission"]["portal_counter"], {"for_stage": "notification", "computed_utc": None, "shown_utc": None,
                                                             "legal_minus_portal_seconds": None})
        self.submit(self.notice(), nid="D")
        self.refused("form", self.submit, self.notice("notification"), NT, "D", portal_counter=FR)   # FAQ 26: no counter there

    def test_final_report_deadlines(self):
        self.submit(self.notice())
        self.submit(self.notice("notification"), NT)
        r = self.submit(self.notice("final_report", corrective_available_date="2026-12-05T00:00:00Z"), FR)
        self.assertEqual(r["submission"]["legal"]["deadline_utc"], "2026-12-19T00:00:00Z")
        self.assertEqual(self.codes(r), ["late"])
        self.submit(self.notice(stream="incident"), nid="I")
        r = self.submit(self.notice("notification", "incident"), NT, "I")
        self.assertEqual(r["submission"]["legal"]["next_deadline_utc"], "2027-01-03T09:00:00Z")
        self.assertEqual(r["submission"]["portal_counter"]["computed_utc"], "2027-01-03T09:00:00Z")
        r = self.submit(self.notice("final_report", "incident"), FR, "I")
        self.assertEqual((r["submission"]["legal"]["deadline_utc"], r["submission"]["legal"]["notification_submitted_utc"]), ("2027-01-03T09:00:00Z", NT))
        self.assertEqual(self.codes(r), [])

    def test_what_is_not_known_is_null(self):
        r = self.submit(self.notice("intermediate", aware=None), FR, "A")
        self.assertEqual({v for v in r["submission"]["legal"].values()}, {None})
        self.assertIsNone(r["submission"]["portal_counter"])
        r = self.submit(self.notice(aware="2026-08-01T08:00:00Z"), nid="B")     # before 11 September 2026: no obligation
        self.assertEqual((r["submission"]["legal"]["obligation"], r["submission"]["legal"]["late"]), (False, None))
        self.assertEqual(self.codes(r), ["not_yet_obliged"])
        r = self.submit(self.notice(), nid="C", role="open_source_steward")     # Art. 24(3): from 11 December 2027
        self.assertEqual(self.codes(r), ["not_yet_obliged"])

    def test_refusals(self):
        drop = self.notice()
        bad = os.path.join(self.d, "drop", "altered.json")
        with open(drop, encoding="utf-8") as f, open(bad, "w", encoding="utf-8") as g:
            g.write(f.read().replace('"title": "t"', '"title": "u"'))
        self.refused("drop_not_verified", self.submit, bad)
        other = EvidenceLocker(self.led, "acme", "2.0")
        self.refused("product", self.submit, drop, lk=other)
        for kw in ({"nid": ""}, {"nid": " x"}, {"nid": "a\nb"}, {"nid": "x" * 256}, {"csirt": "XX"}, {"csirt": "it"}, {"csirt": "EL"},
                   {"csirt_basis": "because"}, {"role": "importer"}, {"platform_version": "1.6 beta"}, {"platform_version": "16"},
                   {"platform_version": "1.6\n"}, {"when": "2026-12-01"}, {"when": "2026-12-01T10:00:00"}, {"portal_counter": "soon"}):
            with self.subTest(**kw):
                self.refused("form", self.submit, drop, **kw)
        self.refused("future", self.submit, drop, "2999-01-01T00:00:00Z")
        self.refused("order", self.submit, drop, "2026-12-01T07:59:59Z")
        self.refused("stage", self.submit, self.notice("users_informed"))
        self.submit(drop)                              # positive control: the same drop file is taken
        self.refused("already_submitted", self.submit, drop)
        self.refused("already_submitted", self.submit, self.notice())
        self.refused("already_submitted", self.submit, drop, nid="NEW")
        self.refused("order", self.submit, self.notice("notification"), EW)
        self.refused("stream", self.submit, self.notice("notification", "incident"), NT)

    def test_invalid_then_submitted_again_to_the_right_csirt(self):
        from omega_cra_evol.srp_submission import csirt_status
        drop = self.notice()
        self.submit(drop, csirt="FR")
        csirt_status(self.lk, NID, "invalid", "2026-12-01T12:00:00Z")
        r = self.submit(drop, "2026-12-01T13:00:00Z", "NEW")
        self.assertEqual(self.codes(r), [])
        r = self.submit(self.notice("notification"), NT, NID)
        self.assertEqual(self.codes(r), ["after_closed_or_invalid", "csirt_differs"])

    def test_findings(self):
        self.assertEqual(self.codes(self.submit(self.notice("notification"), NT)), ["previous_stage_not_recorded"])
        self.assertEqual(self.codes(self.submit(self.notice(), nid="B", csirt_basis="same_as_first_report", csirt="FR")), ["no_first_report"])
        self.assertEqual(self.codes(self.submit(self.notice(), nid="C", csirt_basis="same_as_first_report")), [])
        self.assertEqual(self.codes(self.submit(self.notice(generated="2026-12-01T10:06:00+00:00"), nid="D")), ["prepared_after_submission"])


class TestOtherEvents(Base):
    def test_outage_moves_no_deadline(self):
        from omega_cra_evol.srp_submission import platform_unavailable
        r = platform_unavailable(self.lk, "2026-12-01T09:00:00Z", "2026-12-01T11:00:00Z", "2026-12-01T09:30:00Z", "IT")
        self.assertEqual({k: v for k, v in r["submission"].items() if k not in ("record_sha3", "kind", "schema", "product_id", "product_version")},
                         {"event": "platform_unavailable", "from_utc": "2026-12-01T09:00:00Z", "to_utc": "2026-12-01T11:00:00Z",
                          "csirt_contacted_utc": "2026-12-01T09:30:00Z", "csirt_country": "IT"})
        platform_unavailable(self.lk, "2026-12-01T09:00:00Z")
        self.refused("order", platform_unavailable, self.lk, "2026-12-01T09:00:00Z", "2026-12-01T08:00:00Z")
        self.refused("form", platform_unavailable, self.lk, "2026-12-01T09:00:00Z", None, "2026-12-01T09:30:00Z")
        self.refused("form", platform_unavailable, self.lk, "2026-12-01T09:00:00Z", None, None, "IT")
        self.refused("future", platform_unavailable, self.lk, "2999-12-01T09:00:00Z")

    def test_requests_and_status(self):
        from omega_cra_evol.srp_submission import csirt_status, information_provided, information_request
        self.refused("unknown_notification", csirt_status, self.lk, NID, "valid", NT)
        self.refused("unknown_notification", information_request, self.lk, NID, "R1", NT)
        self.submit(self.notice())
        self.refused("unknown_request", information_provided, self.lk, NID, "R1", NT)
        r = information_request(self.lk, NID, "R1", NT, "2999-01-01T00:00:00Z")      # a due date is in the future
        self.assertEqual(r["submission"]["due_utc"], "2999-01-01T00:00:00Z")
        self.refused("duplicate_request", information_request, self.lk, NID, "R1", NT)
        self.refused("order", information_provided, self.lk, NID, "R1", "2026-12-03T08:59:59Z")
        information_provided(self.lk, NID, "R1", FR)
        self.refused("duplicate_request", information_provided, self.lk, NID, "R1", FR)
        self.refused("order", information_request, self.lk, NID, "R2", "2026-12-01T09:59:59Z")
        self.refused("order", information_request, self.lk, NID, "R2", NT, EW)
        self.refused("order", csirt_status, self.lk, NID, "closed", "2026-12-01T09:59:59Z")
        self.refused("form", csirt_status, self.lk, NID, "Closed", FR)
        csirt_status(self.lk, NID, "closed", FR)
        other = EvidenceLocker(self.led, "acme", "2.0")
        self.refused("unknown_notification", csirt_status, other, NID, "valid", FR)


class TestReading(Base):
    def records(self):
        from omega_cra_evol.srp_submission import csirt_status, information_provided, information_request, platform_unavailable
        out = [self.submit(self.notice()), self.submit(self.notice("notification"), NT, portal_counter=None),
               self.submit(self.notice(stream="incident"), nid="I", portal_counter="2026-12-03T10:00:00Z"),
               self.submit(self.notice("notification", "incident"), NT, "I"), self.submit(self.notice("intermediate"), FR),
               platform_unavailable(self.lk, AWARE, EW, EW, "IT"), information_request(self.lk, NID, "R", NT, FR),
               information_provided(self.lk, NID, "R", FR), csirt_status(self.lk, NID, "valid", FR)]
        return [r["submission"] for r in out]

    @staticmethod
    def seal(d):
        d = {k: v for k, v in d.items() if k != "record_sha3"}
        return {**d, "record_sha3": sha3_hex(d)}

    def test_closed_at_every_level(self):
        from omega_cra_evol.srp_submission import check_record
        n = 0
        for rec in self.records():
            self.assertEqual(check_record(rec), [], rec["event"])      # positive control
            for path in [()] + [(k,) for k, v in rec.items() if isinstance(v, dict)]:
                def at(d):
                    for k in path:
                        d = d[k]
                    return d
                d = copy.deepcopy(rec)
                at(d)["unknown"] = None
                self.assertTrue(check_record(self.seal(d)), (rec["event"], path)); n += 1
                for k in at(rec):
                    if k == "record_sha3":
                        continue
                    d = copy.deepcopy(rec)
                    del at(d)[k]
                    self.assertTrue(check_record(self.seal(d)), (rec["event"], path, k)); n += 1
                    v = at(rec)[k]
                    for w in (None, True, 7, "", "x y", [], {}, [v]):
                        # null is admitted where the spec says so: there another value of the same record is what changes it
                        if (k, w) == ("entry_idx", 7) or json.dumps(w) == json.dumps(v) or (w is None and (k in ("shown_utc", "to_utc", "due_utc")
                                                 or (k == "platform_version" and rec["portal_counter"] is None))) \
                                or (w == "x y" and k in ("product_id", "product_version", "notice_id", "notification_id", "request_ref")):
                            continue
                        d = copy.deepcopy(rec)
                        at(d)[k] = w
                        self.assertTrue(check_record(self.seal(d)), (rec["event"], path, k, w)); n += 1
        self.assertGreater(n, 400)

    def test_a_derived_value_that_does_not_follow_is_refused(self):
        from omega_cra_evol.srp_submission import check_record
        rec = self.submit(self.notice(), "2026-12-02T09:00:00Z")["submission"]
        self.assertIs(rec["legal"]["late"], True)
        for block, k, v in (("legal", "late", False), ("legal", "deadline_utc", "2026-12-02T10:00:00Z"), ("legal", "obligation", False),
                            ("legal", "next_deadline_utc", "2026-12-04T10:00:00Z"), ("legal", "awareness_utc", "2026-12-01T10:00:00Z"),
                            ("portal_counter", "computed_utc", "2026-12-04T08:00:00Z"), ("portal_counter", "legal_minus_portal_seconds", 0)):
            d = copy.deepcopy(rec)
            d[block][k] = v
            self.assertTrue(check_record(self.seal(d)), (block, k))
        d = copy.deepcopy(rec)
        d["legal"]["late"] = False       # the digest of the record not made again
        self.assertIn("record_sha3", " ".join(check_record(d)))

    def test_verify_binds_the_record(self):
        self.submit(self.notice())
        p = os.path.join(self.d, "p.json")
        self.lk.evidence_pack(p)
        self.assertTrue(verify_pack(p)["ok"] or verify_pack(p)["authenticity"] != "FAIL")
        self.assertEqual(self.lk.verify()["records_checked"], 3)
        from omega_cra_evol.locker import RECORD_KINDS
        self.assertIn("cra_srp_submission", RECORD_KINDS)


class TestAmongOthers(Base):
    """what a rule must not take for another record, and what it must take (29/12/2026, from mutants that survived)"""
    def test_the_right_notice_and_the_right_request(self):
        from omega_cra_evol.srp_submission import csirt_status, information_provided, information_request
        self.notice()
        r = self.submit(self.notice(generated="2026-12-01T09:20:00+00:00"))
        self.assertEqual(r["submission"]["notice"]["entry_idx"], 1)
        information_request(self.lk, NID, "R1", NT)
        information_request(self.lk, NID, "R2", FR)
        self.refused("unknown_request", information_provided, self.lk, NID, "R3", FR)
        information_provided(self.lk, NID, "R1", NT)        # the same instant is not earlier
        self.refused("order", information_provided, self.lk, NID, "R2", NT)
        information_provided(self.lk, NID, "R2", FR)
        self.refused("form", csirt_status, self.lk, "", "valid", FR)
        csirt_status(self.lk, NID, "valid", EW)

    def test_intermediate_reports(self):
        self.submit(self.notice())
        one, two = self.notice("intermediate"), self.notice("intermediate", generated="2026-12-01T09:30:00+00:00")
        self.submit(one, NT)
        self.submit(two, NT)                                # more than one is allowed: Art. 14(6)
        self.refused("already_submitted", self.submit, two, FR)
        self.submit(self.notice("notification"), NT)

    def test_a_valid_status_does_not_reopen(self):
        from omega_cra_evol.srp_submission import csirt_status
        drop = self.notice()
        self.submit(drop)
        csirt_status(self.lk, NID, "valid", FR)
        self.refused("already_submitted", self.submit, drop, NT, "NEW")

    def test_a_counter_shown_by_an_unread_version(self):
        r = self.submit(self.notice(), platform_version="9.9", portal_counter="2026-12-03T10:00:00Z")
        self.assertEqual((self.codes(r), r["submission"]["portal_counter"]["computed_utc"]), ([], None))
        self.assertEqual(r["submission"]["portal_counter"]["legal_minus_portal_seconds"], 22 * 3600)
        r = self.submit(self.notice(), AWARE, "SAME-INSTANT")
        self.assertIs(r["submission"]["legal"]["late"], False)
        self.refused("form", self.submit, self.notice(), "2026-12-01T10:00:00.5Z", "FRACTION")

    def test_a_record_out_of_form_refuses_the_ledger(self):
        from omega_cra_evol.srp_submission import check_record
        self.submit(self.notice())
        good = list(self.lk.ledger.entries())[1]["data"]
        for change in (lambda d: d["notice"].update(entry_idx=-1),
                       lambda d: d.update(submitted_utc="2026-02-30T00:00:00Z"), lambda d: d.update(submitted_utc="2026-12-01T10:00:00.0Z"),
                       lambda d: d["legal"].update(notification_submitted_utc=AWARE)):
            d = copy.deepcopy(good)
            change(d)
            d = TestReading.seal(d)
            self.assertTrue(check_record(d))
            self.assertNotIn("record_sha3", " ".join(check_record(d)))
        for v in (None, [], "x", 7):
            self.assertEqual(check_record(v), ["record: not a JSON object"])
        self.lk.ledger.append(d)
        self.refused("ledger_record", self.submit, self.notice(), nid="NEW")


class TestCli(Base):
    def test_events_exit_codes_and_strict(self):
        drop = self.notice()
        c = ("--ledger", self.led, "--product", "acme", "--version", "1.0")
        s = ("--notification-id", NID, "--role", "manufacturer", "--csirt", "IT", "--csirt-basis", "main_establishment_decisions",
             "--platform-version", "1.6")
        rc, out, err = cli("submission", "submitted", drop, *c, *s, "--at", "2026-12-02T09:00:00Z", "--strict",
                           "--portal-counter", "2026-12-04T09:00:00Z")
        self.assertEqual(rc, 1, err)
        r = json.loads(out)
        self.assertEqual((r["recorded"], [f["code"] for f in r["findings"]]), (1, ["late"]))
        self.assertEqual(r["submission"]["legal"]["next_deadline_utc"], "2026-12-04T08:00:00Z")
        self.assertEqual(r["submission"]["portal_counter"]["shown_utc"], "2026-12-04T09:00:00Z")
        self.assertIn("not a receipt", r["scope"])
        rc, out, _ = cli("submission", "submitted", drop, *c, *s, "--at", "2026-12-02T09:00:00Z")
        self.assertEqual((rc, json.loads(out)["recorded"], json.loads(out)["reasons"][0]["code"]), (1, None, "already_submitted"))
        for a in (("platform-unavailable", "--from", AWARE, "--to", EW, "--csirt-contacted", EW, "--csirt", "IT"),
                  ("information-request", "--notification-id", NID, "--request-ref", "R", "--at", NT, "--due", FR),
                  ("information-provided", "--notification-id", NID, "--request-ref", "R", "--at", FR),
                  ("csirt-status", "--notification-id", NID, "--status", "closed", "--at", FR)):
            rc, out, err = cli("submission", a[0], *c, *a[1:])
            self.assertEqual(rc, 0, (a, out, err))
            self.assertEqual(json.loads(out)["submission"]["event"], a[0].replace("-", "_"))
        rc, _, err = cli("submission", "csirt-status", *c, "--notification-id", "", "--status", "closed", "--at", FR)
        self.assertEqual(rc, 2, err)
        rc, _, err = cli("submission", "csirt-status", *c, "--notification-id", NID, "--status", "valid", "--status", "closed", "--at", FR)
        self.assertEqual(rc, 2, err)
        rc, _, err = cli("submission", "csirt-status", *c, "--notif", NID, "--status", "closed", "--at", FR)
        self.assertEqual(rc, 2, err)      # no abbreviation

    def test_a_long_notification_id_is_echoed(self):
        nid = "A1b2C3d4" * 8
        rc, out, err = cli("submission", "submitted", self.notice(), "--ledger", self.led, "--product", "acme", "--version", "1.0",
                           "--notification-id", nid, "--at", EW, "--role", "manufacturer", "--csirt", "IT", "--csirt-basis", "users")
        self.assertEqual((rc, json.loads(out)["submission"]["notification_id"]), (0, nid), err)


if __name__ == "__main__":
    unittest.main()
