"""Seals of 0.1.0-0.8.0 keep verifying (0.15.0, spec/SEAL_ALGORITHMS.md §6). Those releases wrote the name given to
`cra seal --ts-source`, any string, with its token. tests/data/seals_ts_source_080.json holds four seals made on
2026-12-17 by `cra_evidence.longterm` of the tag v0.8.0 (git archive v0.8.0): three of one record, ts_source "tsa",
"RFC3161" and "" (`cra seal --ts-source ""` of 0.8.0 wrote it, exit 0), which 0.8.0 verifies (ok True, no reasons), and
"renewed", two records, the second with ts_source "tsa", for which 0.8.0 gives the one reason kept in RENEWAL."""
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
try:   # the "none" cells of the CI have no library for Ed25519: there the signature is "not checked", never a pass
    import cryptography  # noqa: F401
    HAVE_CRYPTO = True
except ImportError:
    HAVE_CRYPTO = False
UNCHECKED = "record %d: signature not checked here (no library for ed25519: pip install 'cryptography>=48')"
RENEWAL = "renewal chain: 'renewed before the algorithm broke' rests on UNVERIFIED timestamps (inject timestamp_trust_fn)"


def verify(seal):
    return L.LongTermEvidence.from_dict(seal).verify(now=NOW)


class LegacyTsSource(unittest.TestCase):
    def test_the_seals_of_080_verify_and_are_listed(self):
        self.assertEqual(sorted(SEALS), ["RFC3161", "empty", "renewed", "tsa"])
        self.assertEqual([SEALS[k]["records"][0]["ts_source"] for k in ("RFC3161", "empty", "tsa")], ["RFC3161", "", "tsa"])
        for name, seal in SEALS.items():
            if name == "renewed":   # the legacy record is the second: listed by its own index, and the verdict is 0.8.0's
                r = verify(seal)
                unchecked = [] if HAVE_CRYPTO else [UNCHECKED % 0, UNCHECKED % 1]
                self.assertEqual((r["ok"], r["reasons"], r.get("legacy_ts_source")), (False, unchecked + [RENEWAL], [1]))
                continue
            r = verify(seal)
            want = (True, [], [0]) if HAVE_CRYPTO else (False, [UNCHECKED % 0], [0])   # accepted and listed either way
            self.assertEqual((r["ok"], r["reasons"], r.get("legacy_ts_source")), want, name)

    def test_the_names_of_today_are_not_listed(self):
        for name in ("asserted", "ots", "rfc3161"):
            rec = {"ts_source": name, "token_b64": "eA=="}
            self.assertFalse(L._legacy_ts_source(rec), name)

    def test_what_080_never_wrote_stays_refused(self):
        # 0.8.0 refused a name other than "asserted" without its token, so no such record exists; a name that is not
        # a string could be written only by calling its Python API against its type
        for change in ({"token_b64": None}, {"token_b64": ""}, {"token_b64": 5}, {"ts_source": 7},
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
            if change != {"ts_source": None}:   # an absent name is read as "asserted": only the signature refuses it
                self.assertTrue(any(x.startswith("record 0: value not of the closed record: ") and "'ts_source'" in x
                                    for x in r["reasons"]), (change, r["reasons"]))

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
        self.assertEqual(r["reasons"], ["record 0: invalid signature (chain tampered)" if HAVE_CRYPTO else UNCHECKED % 0])


if __name__ == "__main__":
    unittest.main()
