# SPDX-License-Identifier: AGPL-3.0-or-later
"""30/12/2026 (review) — `cra submission` on a ledger that is not a ledger: a refusal with a code, exit 1, no traceback, and the
file as it was (spec/SRP_SUBMISSION.md §4). Before, the reader's error left the command as a Python traceback, and a line that
is `null`, `[]`, `0` or a string stopped `csirt-status` and the two `information-*` events with an AttributeError."""
import json, os, sys, unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from test_srp_submission_20261229 import NID, Base, cli  # noqa: E402

ROOTS = (b"null", b"[]", b'""', b"0", b"false", b'"x"', b"1.5", b"[null]", b'{"a":1}', b'{"a":1,"a":2}', b"NaN", b"tru", b"{}{}", b"\x00",
         b"\xff\xfe", b"\xef\xbb\xbf{}", b"[" * 2000)
CODES = ("ledger_unreadable", "drop_not_verified", "unknown_notification")


class Unreadable(Base):
    def events(self, drop):
        return (("submitted", drop, "--notification-id", NID, "--at", "2026-12-01T10:00:00Z", "--role", "manufacturer", "--csirt", "IT",
                 "--csirt-basis", "main_establishment_decisions"),
                ("platform-unavailable", "--from", "2026-12-01T09:00:00Z"),
                ("information-request", "--notification-id", NID, "--request-ref", "R", "--at", "2026-12-02T10:00:00Z"),
                ("information-provided", "--notification-id", NID, "--request-ref", "R", "--at", "2026-12-02T10:00:00Z"),
                ("csirt-status", "--notification-id", NID, "--status", "valid", "--at", "2026-12-02T10:00:00Z"))

    def test_a_code_and_nothing_written(self):
        bad = os.path.join(self.d, "bad.jsonl")
        c = ("--ledger", bad, "--product", "acme", "--version", "1.0")
        events = self.events(self.notice())
        for root in ROOTS:
            for ev in events:
                with self.subTest(root=root[:12], event=ev[0]):
                    with open(bad, "wb") as f:
                        f.write(root)
                    rc, out, err = cli("submission", *ev, *c)
                    self.assertEqual(rc, 1, (out, err))
                    self.assertNotIn("Traceback", err)
                    codes = [r["code"] for r in json.loads(out)["reasons"]]
                    self.assertEqual(len(codes), 1, out)
                    self.assertIn(codes[0], CODES)
                    with open(bad, "rb") as f:
                        self.assertEqual(f.read(), root)
        with open(bad, "wb") as f:      # where only this code can answer, it is asked by name
            f.write(b"null")
        for ev in (events[1], events[4]):
            rc, out, err = cli("submission", *ev, *c)
            self.assertEqual([r["code"] for r in json.loads(out)["reasons"]], ["ledger_unreadable"], (ev[0], out, err))

    def test_a_ledger_that_is_read_still_records(self):      # positive control
        self.submit(self.notice())
        n = len(list(self.lk.ledger.entries()))
        rc, out, err = cli("submission", "csirt-status", "--ledger", self.led, "--product", "acme", "--version", "1.0", "--notification-id", NID,
                           "--status", "valid", "--at", "2026-12-20T10:00:00Z")
        self.assertEqual((rc, len(list(self.lk.ledger.entries()))), (0, n + 1), (out, err))


if __name__ == "__main__":
    unittest.main()
