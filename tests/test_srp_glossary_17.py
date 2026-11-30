# SPDX-License-Identifier: AGPL-3.0-or-later
"""ENISA CRA SRP glossary "Version 1.7. Last update: 27 November 2026", read 30/11/2026 (spec/SRP_FIELDS.md): the tables
derived from the snapshot, values and date formats included; row 13 takes "Already exists"; the date fields are no longer
declared UTC (an instant with its offset, kept as written, deadlines in UTC); a notice of the glossary 1.6 is still
checked under 1.6; a sbomify filing is judged by its instant; the drift check is 0 on the page of 30/11 and 1 on the
snapshot of 12/11; under 1.7 a date is RFC 3339 and nothing else. Nine of the fourteen tests fail on the code before this
change (measured: no glossary 20261130 there; eleven on Python 3.9, which refused a one-digit fraction of seconds); the
others guard what does not change (the measured diff, dates with an offset, a notice of 1.6)."""
import io, os, re, shutil, sys, tempfile, unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "scripts"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from omega_cra_evol.notice_check import check_notice                                  # noqa: E402
from datetime import datetime, timezone                                              # noqa: E402
from omega_cra_evol import srp_notice                                                # noqa: E402
from omega_cra_evol.vuln import parse_utc                                            # noqa: E402
from omega_cra_evol.sbomify_import import _check_value, glossary_for                 # noqa: E402
from omega_cra_evol.srp_notice import CURRENT_GLOSSARY, GLOSSARIES, DryRunDrop, SRPNotice, schema   # noqa: E402
import srp_glossary                                                                 # noqa: E402
from test_srp_glossary_16 import EW_I, EW_V, FR_I, FR_V, N72_I, N72_V, ROW, _load, derive   # noqa: E402

G16, G17 = "enisa_srp_glossary_20261112", "enisa_srp_glossary_20261130"
SRC = os.path.join(ROOT, "spec", "sources")
PAGE17 = os.path.join(ROOT, "tests", "fixtures", "enisa", G17 + ".html")


def derive_values(snapshot, version):
    """The values an enum takes ("Select one: …", read from the "Expected format" cell) and the format of every "Date and
    time" row: "datetime" when the label names no UTC ("(timezone derived from settings)" or nothing), "datetime-utc"
    under the glossaries before 20261130."""
    ours = [s for _, t in GLOSSARIES[version]["groups"] for s in t.values()]
    rows = [r for r in snapshot["rows"] if len(r) >= 10 and ROW.match(r[0])]
    assert len(rows) == len(ours)
    n = 0
    for r, s in zip(rows, ours):
        if r[6].startswith("Select one:"):
            values = [v.strip().strip('"') for v in re.split(r",|\bor\b", r[6][len("Select one:"):])]
            assert s.get("enum") == values, (r[0], s.get("enum"), values)
            n += 1
        if r[6] == "Date and time":
            assert s["format"] == ("datetime" if version == G17 else "datetime-utc"), (r[0], s["format"])
            assert version != G17 or "UTC" not in r[1], r[1]
            n += 1
    return n


class TestDerivation(unittest.TestCase):
    def test_tables_values_and_formats_are_the_snapshot_s(self):
        self.assertEqual(CURRENT_GLOSSARY, G17)
        self.assertEqual(derive(_load(G17), G17), 43)
        self.assertEqual(derive_values(_load(G17), G17), 9)      # rows 1, 8, 11, 13 and v22, v26, v26a, i37, i38
        self.assertEqual(derive_values(_load(G16), G16), 9)
        self.assertEqual(schema("vulnerability", G17)["mitigating_measure_expected_shortly"]["enum"], ["Yes", "No", "Already exists"])

    def test_positive_controls(self):
        with self.assertRaises(AssertionError):                    # row 13 of 1.7 against the tables of 1.6
            derive_values(_load(G17), G16)
        with self.assertRaises(AssertionError):                    # and the other way round
            derive_values(_load(G16), G17)
        snap = _load(G17)
        for r in snap["rows"]:
            if r and r[0] == "13.":
                r[6] = 'Select one: "Yes", "No"'
        with self.assertRaises(AssertionError):
            derive_values(snap, G17)

    def test_measured_changes_since_12_11(self):
        d = srp_glossary.diff(_load(G16), _load(G17))
        self.assertEqual(len(d), 7, d)                             # + the version line, compared by the drift check
        self.assertEqual(sorted({re.match(r"row (\S+)", x).group(1) for x in d}), ["13.", "i37.", "i38.", "v26.", "v26a."])
        self.assertTrue(all("[Field]" in x for x in d if not x.startswith("row 13.")), d)
        old = {r[0]: r for r in _load(G16)["rows"] if len(r) >= 10}
        new = {r[0]: r for r in _load(G17)["rows"] if len(r) >= 10}
        self.assertEqual(list(old), list(new))
        self.assertEqual({k: v[7:10] for k, v in old.items()}, {k: v[7:10] for k, v in new.items()})   # no stage cell changed
        self.assertEqual(sum(1 for r in new.values() if r[1].endswith("(timezone derived from settings)")), 4)


class TestNotices(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.d, ignore_errors=True)

    def test_already_exists_is_taken_under_1_7_only(self):
        for stream, f in (("vulnerability", EW_V), ("incident", EW_I)):
            n = SRPNotice(stream, "early_warning", {**f, "mitigating_measure_expected_shortly": "Already exists"})
            self.assertTrue(n.complete()); self.assertEqual(n.glossary_version, G17)
            p = os.path.join(self.d, DryRunDrop(self.d).prepare(n)["drop_file"])
            r = check_notice(p)
            self.assertTrue(r["verified"], r); self.assertEqual(r["glossary_version"], G17)
            with self.assertRaisesRegex(ValueError, "not in"):
                SRPNotice(stream, "early_warning", {**f, "mitigating_measure_expected_shortly": "Already exists"}, glossary_version=G16)
            for bad in ("already exists", "Already Exists", "Already exists ", "Unknown"):
                with self.assertRaisesRegex(ValueError, "not in"):
                    SRPNotice(stream, "early_warning", {**f, "mitigating_measure_expected_shortly": bad})

    def test_dates_keep_their_offset_and_deadlines_are_utc(self):
        n = SRPNotice("vulnerability", "early_warning", {**EW_V, "awareness_datetime_utc": "2026-11-01T09:00:00+01:00"})
        self.assertEqual(n.payload()["fields"]["awareness_datetime_utc"], "2026-11-01T09:00:00+01:00")   # as written
        self.assertEqual(n.deadline_utc(), "2026-11-02T08:00:00+00:00")
        n = SRPNotice("incident", "early_warning", {**EW_I, "awareness_datetime_utc": "2026-11-01T03:00:00-05:00",
                                                     "incident_datetime_utc": "2026-10-31T23:00:00+05:30"})
        self.assertEqual(n.deadline_utc(), "2026-11-02T08:00:00+00:00")
        # no offset: the zone of the portal settings is not known here, so the instant is not either
        for naive in ("2026-11-01T09:00:00", "2026-11-01 09:00", "2026-08-24 09:15 UTC", "2026-11-01T09:00:00 CET"):
            with self.assertRaises(ValueError, msg=naive):
                SRPNotice("vulnerability", "early_warning", {**EW_V, "awareness_datetime_utc": naive})
            with self.assertRaises(ValueError, msg=naive):
                SRPNotice("incident", "early_warning", {**EW_I, "incident_datetime_utc": naive})

    def test_a_notice_of_the_glossary_1_6_is_still_checked_under_it(self):
        vec = os.path.join(ROOT, "spec", "art14-filing", "v0.2", "vectors", "drop_cve_only.json")
        r = check_notice(vec)
        self.assertTrue(r["verified"], r); self.assertEqual(r["glossary_version"], G16)

    def test_sbomify_filing_judged_by_its_instant(self):
        self.assertEqual(glossary_for("2026-11-26T23:59:59Z"), G16)
        self.assertEqual(glossary_for("2026-11-27T00:00:00Z"), G17)
        self.assertEqual(glossary_for("2026-11-27T00:30:00+01:00"), G16)   # 23:30 UTC on 26/11


class TestClosedDates(unittest.TestCase):
    """Review of 01/12/2026. Under 1.7 a date is RFC 3339 with its offset and nothing else: before, the grammar was the one
    of datetime.fromisoformat of the running Python (a notice built on 3.13 with "20261101T090000Z" was refused by the
    check on 3.9), "+01:60" was read as +02:00 and "2026-11-01+00:00Z" as midnight."""
    OUTSIDE = ("20261101T090000Z", "2026-W44-7T09:00:00Z", "2026-11-01T09:00:00Z\n", " 2026-11-01T09:00:00Z", "2026-11-01T09:00:00z",
               "2026-11-01t09:00:00Z", "2026-11-01 09:00:00Z", "2026-11-01T09:00:00+0100", "2026-11-01T09:00:00+01", "2026-11-01T09:00:00+01:60",
               "2026-11-01T09:00:00+24:00", "2026-11-01T09:00:00+01:00:30", "2026-11-01T09:00:00Z\x00", "2026-11-01+00:00Z", "2026-11-01T09:00Z",
               "2026-11-01T09:00:00,5Z", "2026-02-30T09:00:00Z", "2026-11-01T09:00:60Z", "2026-11-01T24:00:00Z", "2026-11-01T09:00:00.Z",
               "2026-11-01T09:00:00\u00a0Z", "\ufeff2026-11-01T09:00:00Z", "２０２６-11-01T09:00:00Z", "0001-01-01T00:00:00+01:00")
    INSIDE = (("2026-11-01T09:00:00Z", "2026-11-02T09:00:00+00:00"), ("2026-11-01T09:00:00.5Z", "2026-11-02T09:00:00+00:00"),
              ("2026-11-01T09:00:00.123456789+01:00", "2026-11-02T08:00:00+00:00"), ("2026-11-01T09:00:00-00:00", "2026-11-02T09:00:00+00:00"),
              ("2026-11-01T09:00:00.1234Z", "2026-11-02T09:00:00+00:00"),
              ("2026-11-01T23:00:00+14:00", "2026-11-02T09:00:00+00:00"), ("2026-10-31T19:00:00-14:00", "2026-11-02T09:00:00+00:00"),
              ("2026-11-01T09:00:00+23:59", "2026-11-01T09:01:00+00:00"), ("2024-02-29T23:30:00+05:45", "2024-03-01T17:45:00+00:00"),
              ("2025-12-31T23:59:59-12:00", "2026-01-02T11:59:59+00:00"))

    def test_outside_the_grammar_is_refused_under_1_7(self):
        for v in self.OUTSIDE:
            for stream, f, k in (("vulnerability", EW_V, "awareness_datetime_utc"), ("vulnerability", EW_V, "vulnerability_occurred_datetime_utc"),
                                 ("incident", EW_I, "incident_datetime_utc")):
                with self.assertRaises(ValueError, msg=(v, k)):
                    SRPNotice(stream, "early_warning", {**f, k: v})
            with self.assertRaises(ValueError, msg=v):               # a value carried from the earlier stage: the same grammar
                SRPNotice("vulnerability", "notification", {"general_information": "g"}, previous_fields={**EW_V, "awareness_datetime_utc": v})
            with self.assertRaises(ValueError, msg=v):
                _check_value("awareness_datetime_utc", schema("vulnerability", G17)["awareness_datetime_utc"], v, "w")

    def test_inside_the_grammar_is_kept_and_the_deadline_is_the_instant_plus_24_h(self):
        for v, due in self.INSIDE:
            n = SRPNotice("vulnerability", "early_warning", {**EW_V, "awareness_datetime_utc": v})
            self.assertEqual(n.payload()["fields"]["awareness_datetime_utc"], v)
            self.assertEqual(n.deadline_utc(), due, v)
        n = SRPNotice("vulnerability", "notification", {"general_information": "g"},
                      previous_fields={**EW_V, "awareness_datetime_utc": "2026-11-01T09:00:00.5+01:00"})
        self.assertEqual(n.deadline_utc(), "2026-11-04T08:00:00+00:00")                                      # 72 h
        n = SRPNotice("vulnerability", "final_report", {**FR_V, "corrective_available_date": "2026-11-05T00:30:00+14:00"},
                      previous_fields={**EW_V, **N72_V})
        self.assertEqual(n.deadline_utc(), "2026-11-18T10:30:00+00:00")                                      # 14 days

    def test_the_glossary_1_6_keeps_its_own_reading(self):
        # frozen with the notices recorded under it: what parse_utc takes ("+0100" on every Python), a naive value refused,
        # in fields and in previous_fields; a date before year 1 in UTC is a refusal, not a crash
        n = SRPNotice("vulnerability", "early_warning", {**EW_V, "awareness_datetime_utc": "2026-11-01T09:00:00+0100"}, glossary_version=G16)
        self.assertEqual(n.deadline_utc(), "2026-11-02T08:00:00+00:00")
        for bad in ("2026-11-01T09:00:00", "0001-01-01T00:00:00+01:00"):
            with self.assertRaises(ValueError, msg=bad):
                SRPNotice("vulnerability", "early_warning", {**EW_V, "awareness_datetime_utc": bad}, glossary_version=G16)
            with self.assertRaises(ValueError, msg=bad):
                SRPNotice("vulnerability", "notification", {"general_information": "g"}, glossary_version=G16,
                          previous_fields={**EW_V, "awareness_datetime_utc": bad})
            with self.assertRaises(ValueError, msg=bad):
                _check_value("awareness_datetime_utc", schema("vulnerability", G16)["awareness_datetime_utc"], bad, "w")

    def test_a_fraction_of_seconds_is_read_alike_on_every_python(self):
        utc = timezone.utc
        self.assertEqual(parse_utc("2026-11-01T09:00:00.5Z"), datetime(2026, 11, 1, 9, 0, 0, 500000, tzinfo=utc))
        self.assertEqual(parse_utc("2026-11-01T09:00:00.1234Z"), datetime(2026, 11, 1, 9, 0, 0, 123400, tzinfo=utc))
        self.assertEqual(parse_utc("2026-11-01T09:00:00.123456789+01:00"), datetime(2026, 11, 1, 8, 0, 0, 123456, tzinfo=utc))   # cut, not rounded
        self.assertEqual(parse_utc("2026-11-01T09:00:00.999999999Z"), datetime(2026, 11, 1, 9, 0, 0, 999999, tzinfo=utc))

    def test_a_date_of_an_earlier_stage_that_is_only_in_previous_fields(self):
        # i38 is N/A at the final report: it is not copied and nothing else reads it, so only the check of previous_fields does
        for g in (G16, G17):
            ok = {**EW_I, **N72_I, "incident_datetime_utc": "2026-10-31T23:00:00+05:30"}
            SRPNotice("incident", "final_report", dict(FR_I), previous_fields=ok, glossary_version=g)
            with self.assertRaises(ValueError, msg=g):
                SRPNotice("incident", "final_report", dict(FR_I), previous_fields={**ok, "incident_datetime_utc": "2026-10-31T23:00:00"}, glossary_version=g)
        with self.assertRaises(ValueError):       # under 1.7 the closed grammar, there too
            SRPNotice("incident", "final_report", dict(FR_I), previous_fields={**EW_I, **N72_I, "incident_datetime_utc": "2026-10-31T23:00:00+0530"})

    def test_the_names_of_the_current_tables_and_the_source_line(self):
        common, vuln, incident, trailing = (t for _, t in GLOSSARIES[G17]["groups"])
        self.assertEqual(srp_notice.COMMON_FIELDS, {**common, **trailing})
        self.assertIs(srp_notice.VULN_FIELDS, vuln); self.assertIs(srp_notice.INCIDENT_FIELDS, incident)
        self.assertEqual(srp_notice.COMMON_FIELDS["mitigating_measure_expected_shortly"]["enum"], ["Yes", "No", "Already exists"])
        self.assertEqual(srp_notice.VULN_FIELDS["awareness_datetime_utc"]["format"], "datetime")
        self.assertEqual(srp_notice.INCIDENT_FIELDS["incident_datetime_utc"]["format"], "datetime")
        src = GLOSSARIES[G17]["source"]
        self.assertEqual(srp_notice.SRP_GLOSSARY_SOURCE, src)
        self.assertEqual(SRPNotice("vulnerability", "early_warning", dict(EW_V)).payload()["glossary_source"], src)
        for part in ('page "Version 1.7. Last update: 27 November 2026"', "read 2026-11-30", "spec/sources/" + G17 + ".json", "tests/test_srp_glossary_17.py"):
            self.assertIn(part, src)
        self.assertNotEqual(src, GLOSSARIES[G16]["source"])


class TestDrift(unittest.TestCase):
    def check(self, snapshot):
        with open(PAGE17, encoding="utf-8") as f:
            html = f.read()
        out = io.StringIO()
        return srp_glossary.check(html, os.path.join(SRC, snapshot + ".json"), out=out), out.getvalue()

    def test_0_on_the_new_snapshot_1_on_the_old_one(self):
        self.assertEqual(srp_glossary.newest_snapshot(), os.path.join(SRC, G17 + ".json"))
        rc, out = self.check(G17)
        self.assertEqual(rc, 0, out); self.assertIn("identical: 49 rows, 43 numbered fields", out)
        rc, out = self.check(G16)                                  # positive control: the red run of 30/11/2026
        self.assertEqual(rc, 1, out); self.assertIn("in 8 place(s)", out)
        self.assertIn("version line: 'Version 1.6. Last update: 21 October 2026' -> 'Version 1.7. Last update: 27 November 2026'", out)


if __name__ == "__main__":
    unittest.main()
