# SPDX-License-Identifier: AGPL-3.0-or-later
"""ENISA CRA SRP glossary "Version 1.8. Last update: 21 December 2026", read 23/12/2026 (spec/SRP_FIELDS.md): the tables
derived from the snapshot; i31 is "Select one: Yes/Unknown/No" again, and the choice shows a description ("Yes": required,
"Unknown": optional, "No": hidden), the field suspected_malicious_description; every other value of i31 is refused with
the reason, tried over a generated space of values and JSON types; a notice of 1.7 is still checked under 1.7; a sbomify
filing is judged by its instant; the drift check is 0 on the page of 23/12 and 1, in 8 places, on the snapshot of 30/11.
The other changes of 1.8 (texts of 7a, v26, v26a, i37, i38) change no rule. On the code before this change (c4f5f67)
the tests that need the glossary 20261223 fail; the ones that guard what does not change pass (counted in the CHANGELOG)."""
import copy, io, json, os, re, shutil, sys, tempfile, unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "scripts"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from omega_cra_evol import srp_notice                                                # noqa: E402
from omega_cra_evol.notice_check import check_notice                                  # noqa: E402
from omega_cra_evol.sbomify_import import ImportRefused, _check_value, glossary_for, place_filing   # noqa: E402
from omega_cra_evol.srp_notice import CURRENT_GLOSSARY, GLOSSARIES, DryRunDrop, SRPNotice, schema, template   # noqa: E402
import srp_glossary                                                                 # noqa: E402
from test_srp_glossary_16 import EW_I, FR_I, N72_I, ROW, _load, derive             # noqa: E402

G17, G18 = "enisa_srp_glossary_20261130", "enisa_srp_glossary_20261223"
SRC = os.path.join(ROOT, "spec", "sources")
PAGE18 = os.path.join(ROOT, "tests", "fixtures", "enisa", G18 + ".html")
SBOMIFY = os.path.join(ROOT, "tests", "fixtures", "sbomify_4ef6128")
I31, DESC = "suspected_malicious", "suspected_malicious_description"
EW = {k: v for k, v in EW_I.items() if k != I31}            # the early warning of an incident without i31


def derive_values(snapshot, version):
    """The values of every "Select one: …" row, read from its "Expected format" cell ("," "or" and, since 1.8, "/")."""
    ours = [s for _, t in GLOSSARIES[version]["groups"] for s in t.values() if not s.get("shown_by")]
    rows = [r for r in snapshot["rows"] if len(r) >= 10 and ROW.match(r[0])]
    assert len(rows) == len(ours)
    n = 0
    for r, s in zip(rows, ours):
        if r[6].startswith("Select one:"):
            values = [v.strip().strip('"') for v in re.split(r",|/|\bor\b", r[6][len("Select one:"):])]
            assert s.get("enum") == values, (r[0], s.get("enum"), values)
            n += 1
    return n


def ew(**kw):
    f = dict(EW)
    for k, v in kw.items():
        if v is not None:
            f[k] = v
    return f


class TestDerivation(unittest.TestCase):
    def test_tables_and_values_are_the_snapshot_s(self):
        self.assertEqual(CURRENT_GLOSSARY, G18)
        self.assertEqual(derive(_load(G18), G18), 43)
        self.assertEqual(derive_values(_load(G18), G18), 5)          # rows 1, 8, 11, 13, i31
        self.assertEqual(derive_values(_load(G17), G17), 4)          # i31 was free text
        self.assertEqual(schema("incident", G18)[I31]["enum"], ["Yes", "Unknown", "No"])
        self.assertNotIn("max", schema("incident", G18)[I31])
        d = schema("incident", G18)[DESC]
        self.assertEqual((d["glossary_row"], d["format"], d.get("max")), ("i31", "text", None))
        self.assertEqual(d["shown_by"], {"field": I31, "values": {"Yes": "R", "Unknown": "O"}})
        self.assertNotIn(DESC, schema("incident", G17)); self.assertNotIn(DESC, schema("vulnerability", G18))

    def test_positive_controls(self):
        for snap, tables in ((G18, G17), (G17, G18)):                # the format of i31 tells the two apart
            with self.assertRaises(AssertionError, msg=(snap, tables)):
                derive(_load(snap), tables)
        snap = _load(G18)
        for r in snap["rows"]:
            if r and r[0] == "i31.":
                r[6] = "Select one: Yes/No/Unknown"
        with self.assertRaises(AssertionError):
            derive_values(snap, G18)
        bad = copy.deepcopy(GLOSSARIES[G18])                         # a description with cells other than i31's
        bad["groups"][2][1][DESC] = {**bad["groups"][2][1][DESC], "stages": {"early_warning": "O", "notification": "C", "final_report": "-"}}
        GLOSSARIES["_bad"] = bad
        try:
            with self.assertRaises(AssertionError):
                derive(_load(G18), "_bad")
        finally:
            del GLOSSARIES["_bad"]

    def test_measured_changes_since_30_11(self):
        d = srp_glossary.diff(_load(G17), _load(G18))
        self.assertEqual(len(d), 7, d)                               # + the version line, compared by the drift check
        self.assertEqual(sorted({re.match(r"row (\S+)", x).group(1) for x in d}), ["7a.", "i31.", "i37.", "i38.", "v26.", "v26a."])
        self.assertTrue(all("[What this field means]" in x for x in d if not x.startswith("row i31.")), d)
        self.assertEqual(sorted(re.search(r"\[([^]]+)\]", x).group(1) for x in d if x.startswith("row i31.")),
                         ["Expected format", "How you may complete it"])
        old = {r[0]: r for r in _load(G17)["rows"] if len(r) >= 10}
        new = {r[0]: r for r in _load(G18)["rows"] if len(r) >= 10}
        self.assertEqual(list(old), list(new))
        self.assertEqual({k: v[7:10] for k, v in old.items()}, {k: v[7:10] for k, v in new.items()})   # no stage cell changed
        self.assertEqual(sum(1 for r in new.values() if "will always take in account UTC format" in r[3]), 4)


class TestI31(unittest.TestCase):
    def test_the_three_values_and_nothing_else(self):
        for v in ("Yes", "Unknown", "No"):
            SRPNotice("incident", "early_warning", ew(**{I31: v, DESC: "d" if v == "Yes" else None}))
        outside = ["yes", "YES", "no", "unknown", "Yes ", " No", "Yes\n", "Yes\t", "Yes\u00a0", "\ufeffYes", "Yes.", "Y", "N",
                   "True", "False", "0", "1", "Yes/Unknown/No", "Yes, No", "Yes - credential stuffing seen in the logs",
                   "No - non-malicious", "Unknown - under investigation", "Already exists", "N/A", "Not applicable",
                   "\u0423es", "Ye\u0455", "\uff39es", "Yes\x00", "Un-known", "No\u200b"]
        for v in outside:                                            # free text, case, white space, look-alikes, NUL, ZWSP
            with self.assertRaisesRegex(ValueError, r"suspected_malicious: value .* not in \['Yes', 'Unknown', 'No'\]", msg=repr(v)):
                SRPNotice("incident", "early_warning", ew(**{I31: v}))
            with self.assertRaises(ImportRefused, msg=repr(v)):
                _check_value(I31, schema("incident", G18)[I31], v, "w")
        for v in (1, 0, True, False, 1.5, ["Yes"], {"v": "Yes"}):    # other JSON types
            with self.assertRaisesRegex(ValueError, "JSON type", msg=repr(v)):
                SRPNotice("incident", "early_warning", ew(**{I31: v}))
        for v in ("", None):                                         # absent: required at the early warning, so missing
            self.assertEqual(SRPNotice("incident", "early_warning", ew(**{I31: v})).missing(), [I31])
        n = 0
        for v in outside[:24]:                                       # positive control: the glossaries 1.6 and 1.7 took free text
            if v.strip() and "\x00" not in v:
                SRPNotice("incident", "early_warning", ew(**{I31: v}), glossary_version=G17)
                n += 1
        self.assertEqual(n, 24)

    def test_the_description_by_choice_and_stage(self):
        cases = 0
        for choice in ("Yes", "Unknown", "No", None):
            for desc in ("stolen credentials", None):
                f = ew(**{I31: choice, DESC: desc})
                hidden = choice not in ("Yes", "Unknown")
                if desc and hidden:
                    with self.assertRaisesRegex(ValueError, r"suspected_malicious_description \(row i31\): shown only when suspected_malicious is one of"):
                        SRPNotice("incident", "early_warning", f)
                else:
                    n = SRPNotice("incident", "early_warning", f)
                    want = ([I31] if choice is None else []) + ([DESC] if choice == "Yes" and not desc else [])
                    self.assertEqual(n.missing(), want, (choice, desc)); self.assertEqual(n.complete(), not want)
                    self.assertEqual(n.payload()["missing_required"], want)
                cases += 1
        self.assertEqual(cases, 8)
        for blank in ("", "   "):                                    # a blank description is absent, so missing with "Yes"
            self.assertEqual(SRPNotice("incident", "early_warning", ew(**{I31: "Yes", DESC: blank})).missing(), [DESC])
        for v in (1, ["d"], {"d": 1}, True):
            with self.assertRaisesRegex(ValueError, "JSON type"):
                SRPNotice("incident", "early_warning", ew(**{I31: "Yes", DESC: v}))
        for bad in (["Yes"], {"v": "Yes"}, 1, True):                 # the description written before a choice that is no string: a refusal, not a crash
            with self.assertRaises(ValueError, msg=repr(bad)):
                SRPNotice("incident", "early_warning", {DESC: "d", **EW, I31: bad})
        SRPNotice("incident", "early_warning", ew(**{I31: "Yes", DESC: "x" * 10000}))   # no maximum in the glossary
        with self.assertRaisesRegex(ValueError, "not a field of stage final_report"):    # N/A at the final report, like i31
            SRPNotice("incident", "final_report", {**FR_I, DESC: "d"}, previous_fields={**EW_I, **N72_I})
        with self.assertRaisesRegex(ValueError, "field not in the SRP schema"):         # not a field under 1.7, nor of a vulnerability
            SRPNotice("incident", "early_warning", ew(**{I31: "Yes", DESC: "d"}), glossary_version=G17)
        self.assertIn(DESC, template("incident", "early_warning")); self.assertNotIn(DESC, template("incident", "final_report"))
        for stage in ("intermediate", "users_informed"):             # rule 9: no column, so no condition (like v22, v29, v30)
            SRPNotice("incident", stage, {I31: "No", DESC: "d"})

    def test_the_description_at_72_h(self):
        prev = ew(**{I31: "Yes", DESC: "stolen credentials"})
        n = SRPNotice("incident", "notification", dict(N72_I), previous_fields=prev)   # both copied
        self.assertEqual((n.fields[I31], n.fields[DESC], n.missing()), ("Yes", "stolen credentials", []))
        n = SRPNotice("incident", "notification", {**N72_I, I31: "Yes"}, previous_fields=prev)   # same choice: copied
        self.assertEqual(n.fields[DESC], "stolen credentials")
        n = SRPNotice("incident", "notification", {**N72_I, I31: "No"}, previous_fields=prev)    # updated to "No": not copied
        self.assertNotIn(DESC, n.fields); self.assertEqual(n.missing(), [])
        n = SRPNotice("incident", "notification", {**N72_I, I31: "Unknown"}, previous_fields=prev)
        self.assertNotIn(DESC, n.fields); self.assertEqual(n.missing(), [])
        n = SRPNotice("incident", "notification", {**N72_I, I31: "Yes"}, previous_fields=ew(**{I31: "Unknown"}))
        self.assertEqual(n.missing(), [DESC])                        # "Yes" now: a description is needed
        n = SRPNotice("incident", "notification", {**N72_I, I31: "Yes", DESC: "new"}, previous_fields=prev)
        self.assertEqual(n.fields[DESC], "new")
        with self.assertRaisesRegex(ValueError, "shown only when"):
            SRPNotice("incident", "notification", {**N72_I, I31: "No", DESC: "d"}, previous_fields=prev)
        with self.assertRaisesRegex(ValueError, "not in"):            # a free text of 1.7 carried into a 72 h notice of 1.8
            SRPNotice("incident", "notification", dict(N72_I), previous_fields=ew(**{I31: "Yes - stolen credentials"}))
        free = ew(**{I31: "Yes - stolen credentials"})               # previous_fields is the earlier payload as given (here one of 1.7):
        n = SRPNotice("incident", "notification", {**N72_I, I31: "Yes", DESC: "stolen credentials"}, previous_fields=free)
        self.assertEqual((n.missing(), n.previous_fields[I31]), ([], "Yes - stolen credentials"))   # the choice given now is the one judged
        SRPNotice("incident", "final_report", dict(FR_I), previous_fields={**free, **N72_I})        # i31 is not copied at the final report
        with self.assertRaisesRegex(ValueError, "previous_fields: suspected_malicious: JSON type"):  # its JSON type is checked all the same
            SRPNotice("incident", "final_report", dict(FR_I), previous_fields={**EW, I31: ["Yes"], **N72_I})


class TestNotices(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.d, ignore_errors=True)

    def test_round_trip_under_1_8_and_a_notice_of_1_7_under_1_7(self):
        for n, g in ((SRPNotice("incident", "early_warning", ew(**{I31: "Yes", DESC: "stolen credentials"})), G18),
                     (SRPNotice("incident", "early_warning", ew(**{I31: "Yes - stolen credentials"}), glossary_version=G17), G17)):
            p = os.path.join(self.d, DryRunDrop(self.d).prepare(n)["drop_file"])
            r = check_notice(p)
            self.assertTrue(r["verified"], r); self.assertEqual(r["glossary_version"], g)
            with open(p, encoding="utf-8") as f:
                self.assertEqual(json.load(f)["glossary_source"], GLOSSARIES[g]["source"])

    def test_sbomify_filing_judged_by_its_instant(self):
        self.assertEqual(glossary_for("2026-12-20T23:59:59Z"), G17)
        self.assertEqual(glossary_for("2026-12-21T00:00:00Z"), G18)
        self.assertEqual(glossary_for("2026-12-21T00:30:00+01:00"), G17)   # 23:30 UTC on 20/12
        with open(os.path.join(SBOMIFY, "filing_BA1rXunidkQE_early_warning_1.json"), encoding="utf-8") as f:
            filing = json.load(f)
        self.assertEqual(filing["snapshot"]["srp_fields"]["suspected_unlawful"], "Yes - unauthorised access with stolen credentials")
        for at, ok in (("2026-12-20T12:00:00Z", True), ("2026-12-21T12:00:00Z", False)):
            g = dict(filing, filed_at=at)
            if ok:                                                   # positive control: free text taken under 1.7
                self.assertEqual(place_filing(g, "incident")["glossary_version"], G17)
            else:
                with self.assertRaisesRegex(ImportRefused, "suspected_malicious: value .* not in"):
                    place_filing(g, "incident")
        g = copy.deepcopy(filing); g["filed_at"] = "2026-12-21T12:00:00Z"; g["snapshot"]["srp_fields"]["suspected_unlawful"] = "Yes"
        placed = place_filing(g, "incident")
        self.assertEqual((placed["glossary_version"], placed["fields"][I31]), (G18, "Yes"))
        n = SRPNotice("incident", "early_warning", {**placed["fields"], "notification_type": "Incident", "manufacturer_name": "m"},
                      previous_fields=placed["previous_fields"])
        self.assertIn(DESC, n.missing())                             # sbomify carries no description: incomplete, said


class TestCurrentNames(unittest.TestCase):
    def test_the_names_of_the_current_tables_and_the_source_line(self):
        common, vuln, incident, trailing = (t for _, t in GLOSSARIES[G18]["groups"])
        self.assertEqual(srp_notice.COMMON_FIELDS, {**common, **trailing})
        self.assertIs(srp_notice.VULN_FIELDS, vuln); self.assertIs(srp_notice.INCIDENT_FIELDS, incident)
        self.assertEqual(srp_notice.INCIDENT_FIELDS[I31]["enum"], ["Yes", "Unknown", "No"])
        src = GLOSSARIES[G18]["source"]
        self.assertEqual(srp_notice.SRP_GLOSSARY_SOURCE, src)
        self.assertEqual(SRPNotice("incident", "early_warning", ew(**{I31: "No"})).payload()["glossary_source"], src)
        for part in ('page "Version 1.8. Last update: 21 December 2026"', "read 2026-12-23", "spec/sources/" + G18 + ".json", "tests/test_srp_glossary_18.py"):
            self.assertIn(part, src)
        self.assertEqual(GLOSSARIES[G18]["page"], srp_glossary.PAGE[G18 + ".json"][0])


class TestDrift(unittest.TestCase):
    def check(self, snapshot):
        with open(PAGE18, encoding="utf-8") as f:
            html = f.read()
        out = io.StringIO()
        return srp_glossary.check(html, os.path.join(SRC, snapshot + ".json"), out=out), out.getvalue()

    def test_0_on_the_new_snapshot_1_on_the_old_one(self):
        self.assertEqual(srp_glossary.newest_snapshot(), os.path.join(SRC, G18 + ".json"))
        rc, out = self.check(G18)
        self.assertEqual(rc, 0, out); self.assertIn("identical: 49 rows, 43 numbered fields", out)
        rc, out = self.check(G17)                                    # positive control: the red run of 21-23/12/2026
        self.assertEqual(rc, 1, out); self.assertIn("in 8 place(s)", out)
        self.assertIn("version line: 'Version 1.7. Last update: 27 November 2026' -> 'Version 1.8. Last update: 21 December 2026'", out)
        self.assertIn("row i31. [Expected format]: 'Free text' -> 'Select one: Yes/Unknown/No'", out)


if __name__ == "__main__":
    unittest.main()
