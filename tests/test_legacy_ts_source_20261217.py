"""Seals of 0.1.0-0.8.0 keep verifying (0.15.0, spec/SEAL_ALGORITHMS.md §6). Those releases wrote the name given to
`cra seal --ts-source`, any string, with its token. tests/data/seals_ts_source_080.json holds two seals made on
2026-12-17 by `cra_evidence.longterm` of the tag v0.8.0 (git archive v0.8.0), one record each, ts_source "tsa" and
"RFC3161"; 0.8.0 verifies both (ok True, no reasons)."""
import copy
import json
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from omega_cra_evol import longterm as L  # noqa: E402

with open(os.path.join(ROOT, "tests", "data", "seals_ts_source_080.json"), encoding="utf-8") as f:
    SEALS = json.load(f)
NOW = 1763000200.0


def verify(seal):
    return L.LongTermEvidence.from_dict(seal).verify(now=NOW)


class LegacyTsSource(unittest.TestCase):
    def test_the_seals_of_080_verify_and_are_listed(self):
        for name, seal in SEALS.items():
            r = verify(seal)
            self.assertEqual((r["ok"], r["reasons"], r.get("legacy_ts_source")), (True, [], [0]), name)

    def test_the_names_of_today_are_not_listed(self):
        for name in ("asserted", "ots", "rfc3161"):
            rec = {"ts_source": name, "token_b64": "eA=="}
            self.assertFalse(L._legacy_ts_source(rec), name)

    def test_what_080_never_wrote_stays_refused(self):
        # 0.8.0 refused a name other than "asserted" without its token, so no such record exists; nor does a name
        # that is not a string, or an empty one
        for change in ({"token_b64": None}, {"token_b64": ""}, {"token_b64": 5}, {"ts_source": ""}, {"ts_source": 7},
                       {"ts_source": ["tsa"]}, {"ts_source": None}):
            seal = copy.deepcopy(SEALS["tsa"])
            rec = seal["records"][0]
            for k, v in change.items():
                if v is None:
                    rec.pop(k, None)
                else:
                    rec[k] = v
            r = verify(seal)
            self.assertFalse(r["ok"], change)
            self.assertNotIn("legacy_ts_source", r, change)

    def test_a_legacy_record_is_never_attested(self):
        seal = SEALS["tsa"]
        r = L.LongTermEvidence.from_dict(seal).verify(now=NOW, timestamp_trust_fn=lambda rec: rec.get("ts_source") == "rfc3161")
        self.assertFalse(r["ok"])
        self.assertTrue(any("NOT attested" in x for x in r["reasons"]), r["reasons"])

    def test_the_signature_still_binds_the_name(self):
        seal = copy.deepcopy(SEALS["tsa"])
        seal["records"][0]["ts_source"] = "tsb"
        r = verify(seal)
        self.assertFalse(r["ok"])
        self.assertIn("record 0: invalid signature (chain tampered)", r["reasons"])


if __name__ == "__main__":
    unittest.main()
