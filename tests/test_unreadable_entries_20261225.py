# SPDX-License-Identifier: AGPL-3.0-or-later
"""0.17.0 (25/12/2026): what is looked for by kind, type or name and cannot be read is refused or counted, never passed over
(verifiers/README.md, "The kind of a record"; spec/SBOM_INGEST.md, amendment of 25/12/2026), and a bound on nesting is a number,
not the stack of the interpreter. The verdicts of the four verifiers on the same ledgers are in verifiers/differential.py."""
import contextlib
import importlib.util
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)
import test_time_anchor_key_id_20261117 as K  # noqa: E402
from omega_cra_evol import art14_attest, canonical, cli, feeds, notice_check, sbom, time_anchor as TA  # noqa: E402
from omega_cra_evol.locker import EvidenceLocker, _bind  # noqa: E402
from omega_cra_evol.vuln import VulnerabilityRecord  # noqa: E402
from omega_cra_evol.verify_pack import verify_pack  # noqa: E402

UNREAD = ({}, {"kind": None}, {"kind": ["cra_sbom"]}, {"kind": 5}, {"kind": ""})


def deep_call(fn, frames=800):
    return fn() if frames == 0 else deep_call(fn, frames - 1)


class Kinds(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, ignore_errors=True)
        self.n = 0

    def locker(self, *records):
        self.n += 1
        lk = EvidenceLocker(os.path.join(self.d, f"{self.n}.jsonl"), "p", "1")
        lk.ledger.append(_bind({"kind": "cra_vuln", "product_id": "p", "vuln_id": "CVE-2026-1", "awareness_utc": "2026-12-01T00:00:00Z"}))
        for r in records:
            lk.ledger.append(r)
        return lk

    def test_the_locker_refuses_a_record_whose_kind_is_not_read(self):
        out = os.path.join(self.d, "p.json")
        for k in UNREAD:
            lk = self.locker({**k, "record_sha3": "0" * 64})
            v = lk.verify()
            self.assertFalse(v["chain_ok"], k)
            self.assertIn("idx 1: kind is not", v["failures"][0])
            for call in (lambda: lk.evidence_pack(out), lambda: lk.match_components(["a"]), lk._records):
                with self.assertRaisesRegex(ValueError, "kind is not a non-empty string"):
                    call()
        lk = self.locker({"kind": "note"})                    # another tool's record, a readable kind: not judged, and said
        self.assertTrue(lk.verify()["chain_ok"])
        lk.evidence_pack(out)
        says = [x["detail"] for x in verify_pack(out, lk.ledger.path)["layers"] if x["layer"] == "ledger-chain"]
        self.assertEqual(says, ["3 entries, records bound, pack anchored at idx 2; 1 of a kind not known here, not judged, first at idx 1"])

    def test_verify_seal_and_check_notice(self):
        for k in UNREAD:
            path = self.locker({**k, "lte": {}}).ledger.path
            with contextlib.redirect_stdout(io.StringIO()) as out:
                rc = cli.main(["verify-seal", "--ledger", path])
            got = json.loads(out.getvalue())
            self.assertEqual((rc, got["reasons"]), (1, ["the ledger does not verify: no seal evaluated"]))
            self.assertIn("idx 1: kind is not", got["ledger"]["failures"][0])
            reasons = []
            self.assertIsNone(notice_check._ledger_record(path, {"notice_id": "x"}, reasons))
            self.assertIn("ledger entry idx 1: kind is not", reasons[0])
        reasons = []
        notice_check._ledger_record(self.locker().ledger.path, {"notice_id": "x"}, reasons)
        self.assertEqual(reasons, ["0 ledger records for notice_id x (exactly one expected)"])

    def test_the_receipt_names_the_reason(self):
        lk = self.locker()
        out = os.path.join(self.d, "p.json")
        lk.evidence_pack(out)
        for rec, subject, reason in (({"kind": 5}, "ledger_anchor", "record_unbound"),
                                     ({"kind": "cra_sbom", "source": "x"}, "source_documents", "record_malformed"),
                                     ({"kind": "cra_sbom", "source": {"format": 5}}, "source_documents", "record_malformed")):
            shutil.copy(lk.ledger.path, os.path.join(self.d, "l2.jsonl"))
            other = EvidenceLocker(os.path.join(self.d, "l2.jsonl"), "p", "1")
            other.ledger.append(_bind(rec))
            r = verify_pack(out, other.ledger.path)
            self.assertFalse(r["ok"])
            got = r["states"][subject]
            self.assertEqual((got["state"], got["reasons"]), ("contradicted", [reason]), rec)
            if subject == "source_documents":
                self.assertIn("1 record(s) with a malformed source hash", [x["detail"] for x in r["layers"] if x["layer"] == "source-documents"][0])


class Sboms(unittest.TestCase):
    def source(self, doc, read):
        return read("x.json", "p", "1", raw=json.dumps(doc).encode(), allow_nonconformant=True)

    def test_a_component_not_indexed_is_counted(self):
        ok = {"type": "library", "name": "a", "version": "1", "components": [{"type": "library", "name": ""}]}
        doc = {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1, "components": [ok]}
        r = self.source(doc, sbom.sbom_from_cyclonedx)
        self.assertEqual((len(r.components), r.source["components_declared"], r.source["components_unnamed"]), (1, 1, 1))
        doc["components"] += ["x", {"type": "library"}, {"type": "library", "name": 5}]
        self.assertEqual(self.source(doc, sbom.sbom_from_cyclonedx).source["components_unnamed"], 4)
        doc["components"] = [{"type": "library", "name": "a"}]
        self.assertNotIn("components_unnamed", self.source(doc, sbom.sbom_from_cyclonedx).source)      # as before when there is none

    def test_spdx(self):
        doc = {"spdxVersion": "SPDX-2.3", "SPDXID": "SPDXRef-DOCUMENT", "packages": [{"SPDXID": "SPDXRef-a", "name": "a"}]}
        self.assertNotIn("packages_unreadable", self.source(doc, sbom.sbom_from_spdx).source)
        doc["packages"] += ["x", 5]
        self.assertEqual(self.source(doc, sbom.sbom_from_spdx).source["packages_unreadable"], 2)
        info = {"type": "CreationInfo", "@id": "_:c", "specVersion": "3.0.1", "created": "2026-01-01T00:00:00Z", "createdBy": ["https://e.x/p"]}
        graph = [info, {"type": "Person", "spdxId": "https://e.x/p", "creationInfo": "_:c", "name": "P"}]
        for i, t in enumerate(("software_Package", "ai_AIPackage", "dataset_DatasetPackage")):
            graph.append({"type": t, "spdxId": f"https://e.x/{i}", "creationInfo": "_:c", "name": t})
        graph[-1]["dataset_datasetType"] = ["text"]
        doc = {"@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld", "@graph": graph}
        r = self.source(doc, sbom.sbom_from_spdx)
        self.assertEqual(sorted(c.name for c in r.components), ["ai_AIPackage", "dataset_DatasetPackage", "software_Package"])
        self.assertEqual((r.source["packages_declared"], r.source["roots_excluded"]), (3, 0))
        self.assertNotIn("elements_unreadable", r.source)
        rooted = graph + [{"type": "SpdxDocument", "spdxId": "https://e.x/d", "creationInfo": "_:c", "rootElement": ["https://e.x/1", "https://e.x/r"]},
                          {"type": "software_File", "spdxId": "https://e.x/r", "name": "f", "software_primaryPurpose": "file"},
                          {"type": "dataset_DatasetPackage", "spdxId": "https://e.x/n", "creationInfo": "_:c"}]
        rooted[3] = dict(graph[3], software_primaryPurpose="model")
        comps, _, purpose = sbom._spdx3_components({"@graph": rooted[::-1]})
        self.assertEqual((sorted(c.name for c in comps), purpose), (["dataset_DatasetPackage", "software_Package"], "MODEL"))
        r = self.source({"@context": doc["@context"], "@graph": rooted}, sbom.sbom_from_spdx)
        self.assertEqual((r.source["packages_declared"], r.source["packages_unnamed"], r.source["roots_excluded"]), (4, 1, 1))
        graph += ["x", {"name": "no type"}, {"type": 5}]
        self.assertEqual(self.source(doc, sbom.sbom_from_spdx).source["elements_unreadable"], 3)


class Feeds(unittest.TestCase):
    def osv(self, vulns, full=None):
        with mock.patch.object(feeds, "_post_json", lambda *a: {"results": [{"vulns": vulns}]}), \
                mock.patch.object(feeds, "_get_json", lambda *a: full or {}):
            r = feeds.osv_query_batch([{"name": "a", "version": "1"}])
        return r["results"], r["error"]

    def test_osv(self):
        self.assertEqual(self.osv([{"id": "GHSA-1"}], {"aliases": ["CVE-1"]}), ([["CVE-1", "GHSA-1"]], None))
        self.assertEqual(self.osv([{"id": "GHSA-1", "aliases": []}]), ([["GHSA-1"]], None))
        for v in ("x", {}, {"id": None}, {"id": ""}, {"id": 5}):
            self.assertEqual(self.osv([{"id": "GHSA-1"}, v]), ([], "ValueError: OSV returned a vulnerability without a readable id"))
        for aliases in ("CVE-1", [None], [""], 5):
            for call in (lambda: self.osv([{"id": "G", "aliases": aliases}]), lambda: self.osv([{"id": "G"}], {"aliases": aliases})):
                self.assertEqual(call(), ([], "ValueError: OSV: the aliases of G are not a list of identifiers"))

    def test_the_catalogues_count_what_they_could_not_read(self):
        control = feeds.KEV_POSITIVE_CONTROL
        with mock.patch.object(feeds, "_get_json", lambda *a: {"vulnerabilities": [{"cveID": control}, {"cveId": "CVE-2"}, "x", {"cveID": 5}, {"cveID": [control]}, {"cveID": ""}]}):
            kev = feeds.cisa_kev_ids()
        self.assertEqual((kev["ids"], kev["entries_unreadable"], kev["error"]), ({control}, 5, None))
        rows = [{"id": "EUVD-1", "aliases": control + "\nGHSA-a "}, {"cve": ["cve-3", 5]}, {"cve_id": "CVE-2"}, "x", {"id": " ", "aliases": [5]}]
        with mock.patch.object(feeds, "_get_json", lambda *a: rows):
            euvd = feeds.euvd_kev_ids()
        self.assertEqual((euvd["ids"], euvd["entries_unreadable"], euvd["error"]), ({"EUVD-1", control, "GHSA-A", "CVE-3"}, 3, None))
        self.assertEqual(feeds.exploitation_signal(["CVE-2"], kev, euvd)["entries_unreadable"], {"cisa_kev": 5, "enisa_euvd": 3})


class Nesting(unittest.TestCase):
    def test_json_is_read_to_512_levels_on_every_interpreter(self):
        def text(n):
            return ('{"k":' * n + "1" + "}" * n).encode()
        for read in (lambda b: art14_attest._strict_json(b, "x"), lambda b: notice_check._parse_json_object(b, "x")):
            for call in (lambda f: f(), deep_call):            # from the top, and 800 calls deep
                self.assertIsInstance(call(lambda: read(text(512))), dict)
                for n in (513, 900, 3000, 20000):
                    with self.assertRaisesRegex(ValueError, "x: JSON nested deeper than 512 levels"):
                        call(lambda: read(text(n)))

    def test_what_is_within_the_bound_does_not_depend_on_the_calls_above(self):
        x = 1
        for _ in range(500):
            x = [x]
        self.assertEqual(deep_call(lambda: canonical.canonical_bytes(x)), b"[" * 500 + b"1" + b"]" * 500)
        c = '{"type":"library","name":"x"}'
        for _ in range(254):
            c = '{"type":"library","name":"x","components":[' + c + "]}"
        raw = ('{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"components":[' + c + "]}").encode()
        self.assertEqual(deep_call(lambda: sbom.sbom_from_cyclonedx("x", "p", "1", raw=raw).source["components_nested"]), 254)

    @unittest.skipUnless(importlib.util.find_spec("jsonschema"), "needs jsonschema")
    def test_a_schema_check_does_not_end_the_process(self):
        """called on a thread with 512 KiB of stack; before 0.17.0 a segmentation fault under Python 3.9, 3.10 and 3.11"""
        code = """if True:
            import threading
            from omega_cra_evol import sbom
            c = {"type": "library", "name": "x"}
            for _ in range(254):
                c = {"type": "library", "name": "x", "components": [c]}
            bom = {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1, "components": [c]}
            threading.stack_size(512 << 10)
            t = threading.Thread(target=lambda: print(sbom.cyclonedx_schema_check(bom)[0]))
            t.start()
            t.join()
            print(threading.stack_size())"""
        p = subprocess.run([sys.executable, "-B", "-c", code], cwd=os.path.dirname(HERE), capture_output=True, text=True, timeout=300)
        self.assertEqual((p.returncode, p.stdout.split()), (0, ["conformant", str(512 << 10)]), p.stderr[-2000:])

    def test_on_deep_stack_gives_the_value_or_the_error(self):
        self.assertEqual(canonical.on_deep_stack(lambda: 7), 7)
        self.assertIsNot(canonical.on_deep_stack(threading.current_thread), threading.current_thread())
        with self.assertRaisesRegex(KeyError, "gone"):
            canonical.on_deep_stack(lambda: {}["gone"])
        with self.assertRaises(SystemExit):                    # not an Exception: it reaches the caller all the same
            canonical.on_deep_stack(lambda: sys.exit(3))

    def test_on_deep_stack_without_a_thread_runs_on_the_caller(self):
        with mock.patch.object(threading.Thread, "start", side_effect=RuntimeError("can't start new thread")):
            self.assertIs(canonical.on_deep_stack(threading.current_thread), threading.current_thread())
            self.assertEqual(canonical.on_deep_stack(lambda: canonical.on_deep_stack(lambda: 7)), 7)   # no lock is held meanwhile
        self.assertEqual(threading.stack_size(), 0)

    def test_an_interrupt_does_not_wait_for_the_check(self):
        """a thread that is not a daemon is waited for when the interpreter closes: under Python 3.13 a Ctrl-C ended the command
        only when the check did (24 s of 25, measured on Linux)"""
        code = """if True:
            import _thread, signal, threading, time
            from omega_cra_evol import canonical
            signal.signal(signal.SIGINT, signal.default_int_handler)   # a launcher with `&` leaves SIGINT ignored: interrupt_main would do nothing
            def check():
                end = time.time() + 40
                while time.time() < end:
                    sum(range(1000))
            threading.Timer(1, _thread.interrupt_main).start()
            canonical.on_deep_stack(check)"""
        t = time.time()
        p = subprocess.run([sys.executable, "-B", "-c", code], cwd=os.path.dirname(HERE), capture_output=True, text=True, timeout=300)
        self.assertIn("KeyboardInterrupt", p.stderr)
        self.assertLess(time.time() - t, 30)

    def test_the_limit_stays_while_another_thread_is_inside(self):
        self.addCleanup(sys.setrecursionlimit, sys.getrecursionlimit())
        sys.setrecursionlimit(1000)                            # whatever the tests before have left
        before, inside, leave, seen = 1000, threading.Event(), threading.Event(), []

        def other():
            with canonical.deep_recursion():
                inside.set()
                leave.wait(60)
                seen.append(sys.getrecursionlimit())
        t = threading.Thread(target=other)
        with canonical.deep_recursion():
            t.start()
            inside.wait(60)
        leave.set()
        t.join()
        self.assertEqual((seen, sys.getrecursionlimit()), ([max(before, canonical.deep_recursion.NEEDED)], before))

    def test_an_attachment_of_500_levels_is_recorded(self):
        """before: a RecursionError out of floatfree (0.16.0 too), and `cra vuln --vex` left with a traceback"""
        x = 1
        for _ in range(500):
            x = {"a": x}
        doc = {"document": {"csaf_version": "2.0", "category": "csaf_vex", "title": "t", "publisher": {}, "tracking": {}}, "product_tree": x}
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, ignore_errors=True)
        lk = EvidenceLocker(os.path.join(d, "l.jsonl"), "p", "1")
        lk.record_vulnerability(VulnerabilityRecord("p", "CVE-2023-44487", False, "2026-11-18T09:00:00Z"), attachments=[{"format": "csaf-2.0", "document": doc}])
        with open(os.path.join(d, "l.jsonl"), encoding="utf-8") as f:
            self.assertEqual(len(f.read().splitlines()), 1)

    def test_markers(self):
        def marker(n, inner="python_version >= '3'"):
            return "(" * n + inner + ")" * n
        for without in (False, True):                          # with `packaging` where it is installed, and the fallback
            with mock.patch.dict(sys.modules, {"packaging.markers": None} if without else {}):
                for call in (lambda f: f(), deep_call):
                    self.assertIs(call(lambda: sbom.marker_applies(marker(100))), True)
                    self.assertIs(call(lambda: sbom.marker_applies(marker(100, "python_version < '3'"))), False)
                    for n in (101, 300, 5000):
                        self.assertIsNone(call(lambda: sbom.marker_applies(marker(n))))
                self.assertIs(sbom.marker_applies("(python_version >= '3') and " * 150 + "(python_version >= '3')"), True)    # one at a time
                self.assertIs(sbom.marker_applies("sys_platform != '" + "(" * 200 + "'"), True)                 # in a string
                self.assertIs(sbom.marker_applies('sys_platform != "' + "(" * 200 + '"'), True)


@K.NEEDS
class Pins(unittest.TestCase):
    """spec/TIME_ANCHOR.md §5 step 8: of many pins, those a path of the token can hold"""

    def setUp(self):
        import test_tsa_keys_20261225 as Q
        self.Q, self.d = Q, tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, ignore_errors=True)
        self.path = Q.Path(self.d)
        lab = K.Lab(tempfile.mkdtemp(dir=self.d), "other")
        self.others = []
        for i in range(TA.FEW_PINS):
            j = lab.j(f"o{i}")
            K._run("openssl", "genpkey", "-algorithm", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", j + ".key")
            K._run("openssl", "req", "-x509", "-new", "-key", j + ".key", "-subj", f"/CN=o{i}", "-days", "2", "-config", lab.j("req.cnf"), "-out", j + ".crt")
            self.others.append(Q.pem(j + ".crt"))

    def ask(self, pins, form):
        given = []
        real = TA._admitted_pins

        def spy(p, *a):
            given.append(p)
            return real(p, *a)
        lte = self.path.seal(self.Q.LongTermEvidence(K.D), form)
        with mock.patch.object(TA, "_admitted_pins", spy):
            fn = TA.make_timestamp_trust_fn(lte, pins)
            ok = fn(lte.records[0])
        return ok, [TA._pem_ders(p) for p in given]

    def test_only_the_pins_of_a_path_are_judged(self):
        j = self.path.j
        root, ca, tsa = (self.Q.pem(j(n)) for n in ("root.crt", "ca.crt", "tsa.crt"))
        for form in self.Q.FORMS:
            for held in ([root], [ca], [tsa], [root, ca], [tsa, root]):
                for pins in (self.others + held, held + self.others):
                    ok, given = self.ask(pins, form)
                    self.assertTrue(ok, form)
                    self.assertEqual(given, [[d for p in pins if p in held for d in TA._pem_ders(p)]])
            ok, given = self.ask(self.others + [self.others[0]], form)      # none: the first ones, for openssl to refuse
            self.assertFalse(ok)
            self.assertEqual(given[0], [d for p in self.others for d in TA._pem_ders(p)])

    def test_the_pins_are_taken_whole(self):
        self.assertEqual(TA.FEW_PINS, 8)                                                     # the number of the specification
        root = self.Q.pem(self.path.j("root.crt"))
        for pins in (self.others[:TA.FEW_PINS - 1] + [root],                                 # few
                     self.others + [root + b"-----BEGIN X509 CRL-----\nAAAA\n-----END X509 CRL-----\n"]):     # a block openssl cannot load
            _, given = self.ask(pins, self.Q.FORMS[0])
            self.assertEqual(given[0], [d for p in pins for d in TA._pem_ders(p)])
        trusted = root.replace(b" CERTIFICATE", b" TRUSTED CERTIFICATE")
        many = b"".join(self.others) + trusted
        with mock.patch.object(TA, "_pins_read", side_effect=AssertionError("read")):
            self.assertIs(TA._near_pins(many, [K.first_der(self.path.j("ca.crt"))], "", 30), many)
        with mock.patch.object(TA, "_pins_read", lambda *a: [b"\x30\x00"]):                  # a name that is not read
            many = b"".join(self.others) + root
            self.assertIs(TA._near_pins(many, [K.first_der(self.path.j("ca.crt"))], "", 30), many)


if __name__ == "__main__":
    unittest.main()
