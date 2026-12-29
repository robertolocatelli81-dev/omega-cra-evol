# SPDX-License-Identifier: AGPL-3.0-or-later
"""29/12/2026 (review) — the instants of a submission record are closed on both sides.

- `--at`, `--from`, `--to`, `--due`, `--portal-counter`, `--csirt-contacted`: RFC 3339 with `Z` or an offset that exists; `+01:60`
  (read as +02:00 by `datetime`), a space or a newline around, a lower-case `t` or `z`, no colon in the offset are `form`
  and write nothing (positive control: `Z` and `+01:00` record the same UTC instant);
- on reading, year 0000 is not an instant (the writer cannot produce it: `datetime` starts at year 1);
- the detail of `late` says how it was counted."""
import os, sys, unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from test_srp_submission_20261229 import AWARE, EW, FR, NID, NT, Base, cli  # noqa: E402

BAD = ("2026-12-01T10:00:00+01:60", "2026-12-01T10:00:00+01:99", " 2026-12-01T10:00:00Z", "2026-12-01T10:00:00Z\n", "2026-12-01t10:00:00Z",
       "2026-12-01T10:00:00z", "2026-12-01 10:00:00Z", "2026-12-01T10:00:00+0100", "2026-12-01T10:00:00", "2026-12-01T10:00:00+24:00",
       "0000-12-01T10:00:00Z", "2026-12-01T10:00:00.5Z")


class Instants(Base):
    def test_only_rfc3339_instants_are_taken(self):
        from omega_cra_evol.srp_submission import csirt_status, information_request, platform_unavailable
        self.submit(self.notice())
        drop = self.notice("notification")
        for v in BAD:
            with self.subTest(v=v):
                self.refused("form", self.submit, drop, when=v)
                self.refused("form", csirt_status, self.lk, NID, "closed", v)
                self.refused("form", information_request, self.lk, NID, "R", v, None)
                self.refused("form", information_request, self.lk, NID, "R", NT, v)
                self.refused("form", platform_unavailable, self.lk, v, EW, EW, "IT")
                self.refused("form", platform_unavailable, self.lk, AWARE, EW, v, "IT")
        self.refused("form", self.submit, self.notice(aware="2026-12-05T08:00:00Z"), nid="P", when="2026-12-05T09:00:00Z",
                     portal_counter="2026-12-07T09:00:00+01:60")
        r = self.submit(drop, when="2026-12-03T10:00:00+01:00")          # positive control: an offset that exists, recorded in UTC
        self.assertEqual(r["submission"]["submitted_utc"], NT)

    def test_the_cli_refuses_them_too(self):
        self.submit(self.notice())
        c = ("--ledger", self.led, "--product", "acme", "--version", "1.0")
        n = len(list(self.lk.ledger.entries()))
        for v in BAD[:8]:
            rc, out, err = cli("submission", "csirt-status", *c, "--notification-id", NID, "--status", "closed", "--at=" + v)
            self.assertEqual((rc, '"form"' in out, len(list(self.lk.ledger.entries()))), (1, True, n), (v, out, err))
        rc, out, err = cli("submission", "csirt-status", *c, "--notification-id", NID, "--status", "closed", "--at=2026-12-20T10:00:00+01:00")
        self.assertEqual((rc, len(list(self.lk.ledger.entries()))), (0, n + 1), (out, err))      # positive control

    def test_year_zero_is_not_read(self):
        from omega_cra_evol.srp_submission import check_record, csirt_status, platform_unavailable
        self.submit(self.notice())
        for r, keys in ((platform_unavailable(self.lk, AWARE, EW, EW, "IT"), ("from_utc", "to_utc", "csirt_contacted_utc")),
                        (csirt_status(self.lk, NID, "valid", FR), ("seen_utc",))):
            d = list(self.lk.ledger.entries())[-1]["data"]
            self.assertEqual(check_record(d), [])                            # positive control: as written it passes
            for k in keys:
                self.assertTrue(any(k in p for p in check_record(dict(d, **{k: "0000-01-01T00:00:00Z"}))), k)

    def test_late_says_how_it_was_counted(self):
        r = self.submit(self.notice(), when="2026-12-02T08:00:01Z")          # 24 h and one second after the declared awareness
        f = [x for x in r["findings"] if x["code"] == "late"]
        self.assertEqual(len(f), 1, r["findings"])
        self.assertIn("counted from the declared instant itself", f[0]["detail"])
        self.assertEqual(self.codes(self.submit(self.notice(), nid="B", when="2026-12-02T08:00:00Z")), [])   # the last second is in time


if __name__ == "__main__":
    unittest.main()
