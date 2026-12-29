# SPDX-License-Identifier: AGPL-3.0-or-later
"""0.17.0: an option given the empty string (an unset variable of a script) is a usage error, exit 2, where it passed for
"not given" and what it asks for was left out in silence; `cra verify-seal --at` after the year 3000 on Windows; no
subcommand takes a prefix of an option (closed since before: this keeps it so)."""
import argparse
import contextlib
import datetime
import importlib.util
import io
import json
import os
import shutil
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from omega_cra_evol import cli  # noqa: E402
from omega_cra_evol.locker import EvidenceLocker  # noqa: E402
from omega_cra_evol.vuln import parse_utc  # noqa: E402


_ARGS = argparse.ArgumentParser()
_ARGS.add_argument("--x")
DASHES_LOST = _ARGS.parse_args(["--x=--"]).x == []


def run(*argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            rc = cli.main(list(argv))
        except SystemExit as e:
            rc = e.code
    return rc, out.getvalue(), err.getvalue()


class Instant(unittest.TestCase):
    def test_one_grammar_on_every_python(self):
        """red before on 3.11+ for the first row, on 3.14 for the hour 24, everywhere for the last row"""
        for t in ("2026-W52-6T10:11:12Z", "2026-12-26T10:11:12,5Z", "2026-12-26T10:11:12+01", "20261226T101112Z", "2026-12-26T1011Z",
                  "2026-12-26T24:00:00Z", "2026-12-26T10:11:12+24:00", "2026-12-26T10:60:00Z", "2026-12-26", "2026-12-26T10:11:12",
                  "2026-12-26T10:11:127Z", "2026-12-26T101Z", "2026-12-26T10:11:12\nZ", "\u0662026-12-26T10:11:12Z",
                  # a fraction in the offset: UTC up to Python 3.12, half a second from 3.13
                  "2026-12-26T10:11:12+00:00:00.5", "2026-12-26T10:11:12-00:00:00.500000", "2026-12-26T10:11:12+01:00:30.5"):
            with self.assertRaises(ValueError, msg=t):
                parse_utc(t)
        for t, want in (("2026-12-26T10:11:12Z", "10:11:12"), ("2026-12-26 10:11:12z", "10:11:12"), (" 2026-12-26T11:11:12+0100 ", "10:11:12"),
                        ("2026-12-26T09:11-01:00", "10:11:00"), ("2026-12-26T10Z", "10:00:00"), ("2026-12-26T10:11:12.1234567Z", "10:11:12.123456"),
                        ("2026-12-26T10:11:12.5Z", "10:11:12.500000"), ("2026-12-26T10:11:42+00:00:30", "10:11:12"),
                        ("2026-12-26\n10:11:12Z", "10:11:12")):               # any one character, as Python 3.9 reads it
            self.assertEqual(parse_utc(t).isoformat(), f"2026-12-26T{want}+00:00", t)

    def test_an_imported_instant_is_converted_on_every_python(self):
        """red before on Python 3.9 and 3.10, whose fromisoformat takes a fraction of 3 or 6 digits only: a ValueError"""
        from omega_cra_evol.sbomify_import import _utc
        for raw, want in (("2026-12-26T11:11:12.5+01:00", "2026-12-26T10:11:12.500000Z"), ("2026-12-26T11:11:12.1234567+01:00", "2026-12-26T10:11:12.123456Z"),
                          ("2026-12-26T11:11:12+01:00", "2026-12-26T10:11:12Z"), ("2026-12-26T10:11:12.5Z", "2026-12-26T10:11:12.5Z"),
                          ("2026-12-26T10:11:12.5+00:00", "2026-12-26T10:11:12.5+00:00")):
            norms = []
            self.assertEqual((_utc("x", raw, norms), len(norms)), (want, int(want != raw)), raw)


def subcommands():
    """{name: parser} of every subcommand, `import sbomify` too, as main() builds them"""
    seen = []

    def stop(self, args=None, namespace=None):
        seen.append(self)
        raise SystemExit(0)
    with mock.patch.object(cli._Parser, "parse_args", stop), contextlib.suppress(SystemExit):
        cli._main([])
    found, todo = {}, [("cra", seen[0])]
    while todo:
        name, p = todo.pop()
        found[name] = p
        for act in p._actions:
            if isinstance(act, argparse._SubParsersAction):
                todo += [(f"{name} {k}", x) for k, x in act.choices.items()]
    return found


class SilentCommandLine(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, ignore_errors=True)
        self.ledger = os.path.join(self.d, "l.jsonl")
        self.base = ("--ledger", self.ledger, "--product", "p", "--version", "1")
        self.vuln = ("vuln", *self.base, "--id", "CVE-2026-1", "--aware", "2026-12-01T00:00:00Z", "--allow-overdue")

    def refused(self, flag, *argv):
        # "--flag=--": argparse makes it a [] on Python 3.9 to 3.11, and passed as absent; on 3.13 it is the value "--"
        for form in ((flag, ""), (flag + "=",)) + (((flag + "=--",),) if DASHES_LOST else ()):
            rc, out, err = run(*argv, *form)
            self.assertEqual((rc, out, f"{flag} needs a value (got '" in err), (2, "", True), (argv[0], form, err))

    def test_a_record_without_its_signed_tip_or_support_period(self):
        for flag in ("--tip-key", "--support-period-end", "--fix-available", "--vex"):
            self.refused(flag, *self.vuln)
            self.assertFalse(os.path.exists(self.ledger), flag)       # nothing recorded
        self.assertEqual(run(*self.vuln)[0], 0)                       # control: the option absent

    def test_a_required_option(self):
        """red before: `vuln --product ""` was exit 0, an event recorded under no product"""
        for flag in ("--product", "--version", "--id", "--aware", "--ledger"):
            argv = list(self.vuln)
            del argv[argv.index(flag):argv.index(flag) + 2]
            self.refused(flag, *argv)
            self.assertFalse(os.path.exists(self.ledger), flag)       # nothing recorded

    def test_a_subcommand_of_a_subcommand(self):
        """red before: `import sbomify --tip-key ""` recorded the filings, exit 0, and signed no tip"""
        fix = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures", "sbomify_4ef6128")
        rid = "s1AfwOnAgUPN"
        imp = ["import", "sbomify", *self.base, "--report", os.path.join(fix, f"report_{rid}.json"),
               "--drop-dir", os.path.join(self.d, "dd"), "--source-version", "4ef6128"]
        for name in sorted(os.listdir(fix)):
            if name.startswith(f"filing_{rid}_"):
                imp += ["--filing", os.path.join(fix, name)]
        for flag in ("--tip-key", "--support-period-end"):
            self.refused(flag, *imp)
            self.assertFalse(os.path.exists(self.ledger), flag)       # nothing recorded
        self.assertEqual(run(*imp)[0], 0)                             # control: the option absent

    def test_a_notice_checked_without_its_ledger(self):
        fields = os.path.join(self.d, "f.json")
        with open(fields, "w", encoding="utf-8", newline="\n") as f:
            json.dump({"notification_type": "Vulnerability", "title": "x", "cve_id": "CVE-2026-1", "summary": "s",
                       "awareness_datetime_utc": "2026-12-01T00:00:00Z", "manufacturer_name": "m", "product_name": "p",
                       "product_version": "1", "member_states_available": ["IT"]}, f)
        self.assertEqual(run(*self.vuln)[0], 0)
        notice = ("notice", *self.base, "--stage", "early_warning", "--fields", fields, "--drop", os.path.join(self.d, "d"))
        self.refused("--previous", *notice)
        rc, out, err = run(*notice)
        self.assertEqual(rc, 0, err)
        drop = os.path.join(self.d, "d", json.loads(out)["drop_file"])
        self.refused("--ledger", "check-notice", drop)
        self.assertEqual(run("check-notice", drop, "--ledger", self.ledger)[0], 0)            # control
        store = os.path.join(self.d, "t.json")
        with open(store, "w", encoding="utf-8", newline="\n") as f:
            f.write("{}")
        for flag in ("--ledger", "--drop"):
            self.refused(flag, "verify-attestation", drop, "--trust-store", store)

    def test_a_seal_without_the_one_it_renews_or_its_key(self):
        for flag in ("--renew", "--seal-key"):
            self.refused(flag, "seal", *self.base, "--pack-sha3", "ab" * 32)
            self.assertFalse(os.path.exists(self.ledger), flag)
        if DASHES_LOST:                                               # a repeatable option: argparse makes it [[]]
            rc, out, err = run("verify-seal", "--ledger", self.ledger, "--tsa-cert=--")
            self.assertEqual((rc, out, "--tsa-cert needs a value (got '--')" in err), (2, "", True), err)

    def test_the_instants(self):
        self.refused("--at", "verify-seal", "--ledger", self.ledger)
        for flag in ("--at", "--exploitation-aware", "--vulnerability-aware", "--placed-on-market", "--substantially-modified",
                     "--support-period-end", "--shorter-use-reason", "--update-issued"):
            given = () if flag == "--at" else ("--at", "2026-12-01T00:00:00Z")
            self.refused(flag, "obligations", *given)

    @unittest.skipUnless(importlib.util.find_spec("cryptography"), "a seal is signed with `cryptography`")
    def test_verify_seal_at_an_instant_after_the_year_3000(self):
        EvidenceLocker(self.ledger, "p", "1").seal_longterm("ab" * 32, external_digest=True)

        class Windows(datetime.datetime):
            @classmethod
            def fromtimestamp(cls, t, tz=None):
                if t > 32536799999:
                    raise OSError(22, "Invalid argument")            # gmtime_s stops at the end of the year 3000
                return super().fromtimestamp(t, tz)
        with mock.patch.object(cli, "datetime", Windows):
            for at in ("2027-01-01T00:00:00Z", "9000-01-01T00:00:00.999999Z"):
                rc, out, err = run("verify-seal", "--ledger", self.ledger, "--at", at)
                self.assertEqual((rc in (0, 1), json.loads(out or "{}").get("at")), (True, at[:19] + "+00:00"), err)

    def test_no_prefix_of_an_option_on_any_subcommand(self):
        found = subcommands()
        self.assertEqual(len(found), 26)                              # cra, its 19 subcommands, `import sbomify` and the 5 of `submission`
        self.assertEqual([k for k, p in found.items() if p.allow_abbrev is not False], [])
        rc, _, err = run(*self.vuln[:-1], "--allow-over")
        self.assertEqual((rc, "unrecognized arguments: --allow-over" in err), (2, True), err)
        self.assertEqual(run(*self.vuln)[0], 0)                       # control


if __name__ == "__main__":
    unittest.main()
