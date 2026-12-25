# SPDX-License-Identifier: AGPL-3.0-or-later
"""0.17.0: `verifyPack` of the JavaScript verifier refuses an option it does not have, with a TypeError that names it and is not a
receipt. Up to 0.16.0 a name written wrongly was passed over, and the verdict was that of a call without the requirement."""
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from omega_cra_evol.locker import EvidenceLocker  # noqa: E402
from omega_cra_evol.sbom import sbom_from_cyclonedx  # noqa: E402

JS = os.path.join(ROOT, "verifiers", "js", "cra-verify.mjs")
OPTIONS = ["ledgerPath", "trustStore", "logPubkeyHex", "requireSources"]
REQUIRE = "requireSources"
# each expression gives the options of one call; the answer is the verdict, or the error thrown
RUN = """
const { verifyPack } = await import(process.argv[2]);
const answer = (f) => { try { const r = f(); return "ok" in r ? r.ok : "no verdict"; } catch (e) { return e.name + ": " + e.message; } };
console.log(JSON.stringify(process.argv.slice(4).map((x) => answer(() => verifyPack(process.argv[3], eval("(" + x + ")"))))));
"""


@unittest.skipUnless(shutil.which("node"), "no node on PATH")
class Options(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.pack = os.path.join(td.name, "p.json")
        doc = os.path.join(td.name, "s.cdx.json")
        with open(doc, "w", encoding="utf-8", newline="\n") as f:
            json.dump({"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1, "metadata": {"component": {"type": "application", "name": "p", "version": "1"}},
                       "components": [{"type": "library", "name": "a", "version": "1", "purl": "pkg:generic/a@1"}]}, f)
        locker = EvidenceLocker(os.path.join(td.name, "p.ledger.jsonl"), "p", "1")
        locker.record_sbom(sbom_from_cyclonedx(doc, "p", "1"), source_path=doc)
        locker.evidence_pack(self.pack)
        shutil.rmtree(os.path.join(td.name, "p.ledger.jsonl.sources"))   # the document of the record is no longer beside the ledger

    def ask(self, *options):
        r = subprocess.run(["node", "--input-type=module", "-e", RUN, "test", pathlib.Path(JS).as_uri(), self.pack] + list(options),
                           capture_output=True, text=True, encoding="utf-8", timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)
        return json.loads(r.stdout)

    def test_the_options_it_has(self):
        self.assertEqual(self.ask("undefined", "{}", "Object.create(null)", *("{%s: undefined}" % o for o in OPTIONS)), [True] * (3 + len(OPTIONS)))
        self.assertEqual(self.ask("{%s: true}" % REQUIRE, "Object.create({%s: true})" % REQUIRE), [False, False])   # the requirement is not met here

    def test_an_unknown_option(self):
        near = [f(o) for o in OPTIONS for f in (str.upper, str.lower, lambda o: o[:-1], lambda o: o + "s", lambda o: o[0] + o[2] + o[1] + o[3:])]
        names = sorted(set(near) - set(OPTIONS)) + ["pin", "constructor", "__proto__x"]
        for name, got in zip(names, self.ask(*("{%s: true}" % n for n in names))):
            self.assertTrue(str(got).startswith("TypeError: unknown option %s (" % name), (name, got))
        hidden = ["Object.create({pin: 1})", "{[Symbol('pin')]: 1}", "Object.defineProperty({}, 'pin', {value: 1})", "{%s: true, pin: 1}" % REQUIRE]
        for x, got in zip(hidden, self.ask(*hidden)):
            self.assertRegex(str(got), r"^TypeError: unknown option (pin|Symbol\(pin\)) \(", x)

    def test_options_that_are_not_an_object(self):
        wrong = ["null", "true", "1", "'x'", "['%s']" % REQUIRE, "new Map([['%s', true]])" % REQUIRE, "() => 1"]
        for x, got in zip(wrong, self.ask(*wrong)):
            self.assertTrue(str(got).startswith("TypeError: the options must be an object"), (x, got))

    def test_an_unknown_flag_of_the_command_lines(self):
        """refused already: usage, never a verdict"""
        commands = [["node", JS], [sys.executable, "-m", "omega_cra_evol.cli"]] + [os.environ[n].split() for n in ("CRA_VERIFY_GO", "CRA_VERIFY_RUST") if os.environ.get(n)]
        for c in commands:
            r = subprocess.run(c + (["verify"] if "-m" in c else []) + [self.pack, "--require-source"], capture_output=True, text=True, encoding="utf-8", timeout=60, cwd=ROOT)
            self.assertEqual((r.returncode, r.stdout), (2, ""), (c, r.stderr))


if __name__ == "__main__":
    unittest.main(verbosity=2)
