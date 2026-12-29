"""spec/BSI_FIELDS.md: a complete document has every field; each field taken away, or given a wrong value, is the one that is missing"""
import copy
import json
import os
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from omega_cra_evol.sbom import cyclonedx_schema_check

H = "ab" * 64


def checker_ready():
    return cyclonedx_schema_check({"bomFormat": "CycloneDX", "specVersion": "1.6"})[0] == "conformant"


def cdx_component(name, ref):
    return {"type": "library", "bom-ref": ref, "name": name, "version": "1.0.0", "manufacturer": {"url": ["https://example.org/"]},
            "purl": f"pkg:generic/{name}@1.0.0",
            "licenses": [{"license": {"id": "MIT", "acknowledgement": "concluded"}}, {"license": {"id": "Apache-2.0", "acknowledgement": "declared"}}],
            "externalReferences": [{"type": "distribution", "url": f"https://example.org/{name}.tgz", "hashes": [{"alg": "SHA-512", "content": H}]},
                                   {"type": "source-distribution", "url": f"https://example.org/{name}-src.tgz", "hashes": [{"alg": "SHA-256", "content": H[:64]}]},
                                   {"type": "rfc-9116", "url": "https://example.org/.well-known/security.txt"}],
            "properties": [{"name": "bsi:component:" + k, "value": v} for k, v in (
                ("filename", name + ".tgz"), ("executable", "non-executable"), ("archive", "archive"), ("structured", "structured"), ("effectiveLicense", "MIT"))]}


def cdx():
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "serialNumber": "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79", "version": 1,
            "metadata": {"timestamp": "2026-12-29T00:00:00Z", "manufacturer": {"contact": [{"email": "sbom@example.org"}]}, "component": cdx_component("app", "a")},
            "components": [cdx_component("lib", "b")],
            "dependencies": [{"ref": "a", "dependsOn": ["b"]}, {"ref": "b"}],
            "compositions": [{"aggregate": "complete", "dependencies": ["a", "b"]}]}


def spdx():
    u = "https://example.org/sbom/"
    g = [{"type": "CreationInfo", "@id": "_:ci", "specVersion": "3.0.1", "created": "2026-12-29T00:00:00Z", "createdBy": [u + "org"]}]

    def el(typ, i, **k):
        g.append({"type": typ, "spdxId": u + i, "creationInfo": "_:ci", **k})

    def rel(i, frm, t, *to, **k):
        el("Relationship", i, **{"from": u + frm, "relationshipType": t, "to": [u + x for x in to], "completeness": "complete", **k})
    el("Organization", "org", name="Example", externalIdentifier=[{"type": "ExternalIdentifier", "externalIdentifierType": "email", "identifier": "sbom@example.org"}])
    el("SpdxDocument", "doc", rootElement=[u + "bom"])
    el("software_Sbom", "bom", rootElement=[u + "a"])
    el("simplelicensing_LicenseExpression", "mit", simplelicensing_licenseExpression="MIT")
    for p, n in (("a", "app"), ("b", "lib")):
        el("software_Package", p, name=n, software_packageVersion="1.0.0", originatedBy=[u + "org"],
           externalIdentifier=[{"type": "ExternalIdentifier", "externalIdentifierType": "packageUrl", "identifier": f"pkg:generic/{n}@1.0.0"}],
           externalRef=[{"type": "ExternalRef", "externalRefType": "securityOther", "locator": ["https://example.org/.well-known/security.txt"]}])
        el("software_File", p + "f", name=n + ".tgz", software_additionalPurpose=["archive", "container"], comment="software_additionalPurpose field is used to indicate the properties of BSI TR-03183-2",
           verifiedUsing=[{"type": "Hash", "algorithm": "sha512", "hashValue": H}],
           externalRef=[{"type": "ExternalRef", "externalRefType": "binaryArtifact", "locator": [f"https://example.org/{n}.tgz"]}])
        el("software_File", p + "s", name=n + "-src.tgz", software_primaryPurpose="source", verifiedUsing=[{"type": "Hash", "algorithm": "sha256", "hashValue": H[:64]}],
           externalRef=[{"type": "ExternalRef", "externalRefType": "sourceArtifact", "locator": [f"https://example.org/{n}-src.tgz"]}])
        rel(p + "r1", p, "hasDistributionArtifact", p + "f")
        rel(p + "r2", p, "hasConcludedLicense", "mit")
        rel(p + "r3", p, "hasDeclaredLicense", "mit")
        rel(p + "r4", p, "other", "mit", comment="hasEffectiveLicense")
        rel(p + "r5", p + "s", "generates", p)
        rel(p + "r6", p, "contains" if p == "a" else "dependsOn", "b" if p == "a" else "a")
    return {"@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld", "@graph": g}


READY = checker_ready()
NEEDS = unittest.skipUnless(READY, "jsonschema[format-nongpl] >= 4.25 not installed: the schema check cannot run here")


class TestBsiFields(unittest.TestCase):
    def report(self, d):
        from omega_cra_evol.bsi_fields import bsi_fields
        return bsi_fields("x.json", json.dumps(d).encode("utf-8"))

    def lacking(self, d):
        """{field: how many} of every table; the document must be valid where the schema can be checked"""
        r = self.report(d)
        self.assertEqual(r["document_valid"], READY, r["document"]["schema_check"])
        f = r["fields"]
        out = {k: v["missing"] for k, v in f["required"].items() if v["missing"]}
        for t in ("if_it_exists", "optional"):
            out.update({k: v["not_found"] for k, v in f[t].items() if v["not_found"]})
        self.assertEqual(r["complete"], READY and f["primary_component"] and not any(v["missing"] for v in f["required"].values()))
        for v in f["required"].values():
            self.assertEqual(v["asked"], v["found"] + v["missing"])
        return out

    def test_complete_documents(self):
        for d in (cdx(), spdx()):
            self.assertEqual(self.lacking(d), {})
            r = self.report(d)
            self.assertEqual(r["complete"], READY)
            self.assertEqual((r["fields"]["components"], r["fields"]["referenced_components"], r["fields"]["primary_component"]), (2, 0, True))

    def test_cyclonedx_field_by_field(self):
        def prop(name, value):
            return lambda d: next(p for p in d["components"][0]["properties"] if p["name"].endswith(name)).update(value=value)

        def ext(i, **k):
            return lambda d: d["components"][0]["externalReferences"][i].update(k)

        def comp(**k):
            return lambda d: d["components"][0].update(k)
        cases = [
            ("sbom_creator", lambda d: d["metadata"].pop("manufacturer")), ("sbom_creator", lambda d: d["metadata"].update(manufacturer={"name": "Example"})),
            ("sbom_creator", lambda d: d["metadata"].update(manufacturer={"url": ["ftp://example.org/"]})),
            ("sbom_timestamp", lambda d: d["metadata"].pop("timestamp")), ("sbom_uri", lambda d: d.pop("serialNumber")),
            ("creator", lambda d: d["components"][0].pop("manufacturer")), ("creator", comp(manufacturer={"name": "Example", "url": ["/about"]})),
            ("name", comp(name="NOASSERTION")), ("version", lambda d: d["components"][0].pop("version")), ("version", comp(version="^1.2")), ("version", comp(version="NONE")),
            ("filename", prop("filename", "/opt/lib.tgz")), ("filename", prop("filename", "C:\\lib.tgz")), ("filename", prop("filename", "")),
            ("dependencies", lambda d: d["dependencies"].pop()), ("dependencies_completeness", lambda d: d["compositions"][0]["dependencies"].pop()),
            ("dependencies_completeness", lambda d: d["compositions"].insert(0, {"aggregate": "not_specified", "dependencies": [d["compositions"][0]["dependencies"].pop()]})),
            ("distribution_licences", lambda d: d["components"][0]["licenses"].pop(0)),
            ("distribution_licences", lambda d: d["components"][0]["licenses"][0]["license"].pop("acknowledgement")),
            ("distribution_licences", lambda d: d["components"][0]["licenses"].__setitem__(0, {"license": {"name": "our own terms", "acknowledgement": "concluded"}})),
            ("sha512", ext(0, hashes=[{"alg": "SHA-256", "content": H[:64]}])), ("sha512", ext(0, hashes=[{"alg": "SHA-512", "content": H[:64]}])), ("sha512", ext(0, hashes=[{"alg": "SHA3-512", "content": H}])),
            ("executable", prop("executable", "yes")), ("archive", prop("archive", "non-archive")), ("structured", prop("structured", "")),
            ("structured", lambda d: d["components"][0]["properties"].append({"name": "bsi:component:structured", "value": "unstructured"})),
            ("source_code_uri", ext(1, url="")), ("deployable_uri", ext(0, url="")), ("other_identifiers", lambda d: d["components"][0].pop("purl")),
            ("original_licences", lambda d: d["components"][0]["licenses"].pop()), ("effective_licence", prop("effectiveLicense", "our own terms")),
            ("source_code_hash", lambda d: d["components"][0]["externalReferences"][1].pop("hashes")),
            ("security_txt", lambda d: d["components"][0]["externalReferences"].pop())]
        for i, (field, change) in enumerate(cases):
            with self.subTest(i=i, field=field):
                d = cdx()
                change(d)
                self.assertEqual(self.lacking(d), {field: 1})
        d = cdx()
        d["components"][0].update({"licenses": [{"expression": "MIT OR Apache-2.0", "acknowledgement": "concluded"}], "cpe": "cpe:2.3:a:x:lib:1.0.0:*:*:*:*:*:*:*"})
        del d["components"][0]["purl"]
        self.assertEqual(self.lacking(d), {"original_licences": 1})
        d["compositions"] = [{"aggregate": "incomplete", "assemblies": ["a", "b"]}]
        self.assertEqual(self.lacking(d), {"original_licences": 1})
        del d["components"][0]["cpe"]
        d["components"][0]["swid"] = {"tagId": "t", "name": "lib"}
        self.assertEqual(self.lacking(d), {"original_licences": 1})

    def test_spdx_field_by_field(self):
        def el(d, i):
            return next(e for e in d["@graph"] if e.get("spdxId", "").endswith("/" + i))

        def drop(i):
            return lambda d: d["@graph"].remove(el(d, i))

        def put(i, **k):
            return lambda d: el(d, i).update(k)
        file_fields = {k: 1 for k in ("filename", "sha512", "executable", "archive", "structured", "deployable_uri")}
        cases = [
            ({"version": 1}, lambda d: el(d, "b").pop("software_packageVersion")), ({"name": 1}, put("b", name="NOASSERTION")),
            ({"creator": 1}, lambda d: el(d, "b").pop("originatedBy")),
            ({"creator": 2, "sbom_creator": 1}, lambda d: el(d, "org").pop("externalIdentifier")),
            ({"creator": 2, "sbom_creator": 1}, lambda d: el(d, "org")["externalIdentifier"][0].update(externalIdentifierType="cve")),
            (file_fields, drop("br1")), ({"filename": 1}, put("bf", name="/opt/lib.tgz")), *(({"sha512": 1}, put("bf", verifiedUsing=[{"type": "Hash", "algorithm": a, "hashValue": v}])) for a, v in (("sha256", H), ("sha512", H[:64]))),
            *(({"distribution_licences": 1}, put("br2", to=[i])) for i in ("https://example.org/licenses/MIT", "https://spdx.org/licenses/our-own")),
            *(({"other_identifiers": 1}, put("b", externalIdentifier=[{"type": "ExternalIdentifier", "externalIdentifierType": a, "identifier": v}])) for a, v in (("gitoid", "x"), ("swid", "NONE"))),
            ({"sbom_creator": 1}, put("doc", creationInfo={"type": "CreationInfo", "specVersion": "3.0.1", "created": "2026-12-29T00:00:00Z", "createdBy": ["https://example.org/unknown"]})),
            ({"executable": 1, "archive": 1, "structured": 1}, lambda d: el(d, "bf").pop("comment")),
            ({"structured": 1}, put("bf", software_additionalPurpose=["archive"])), ({"structured": 1}, put("bf", software_additionalPurpose=["container", "firmware"])),
            ({"dependencies": 1, "dependencies_completeness": 1}, drop("br6")), ({"dependencies_completeness": 1}, lambda d: el(d, "br6").pop("completeness")),
            ({"distribution_licences": 1}, drop("br2")), ({"original_licences": 1}, drop("br3")), ({"effective_licence": 1}, put("br4", comment="another")),
            ({"source_code_uri": 1, "source_code_hash": 1}, drop("br5")), ({"source_code_uri": 1}, lambda d: el(d, "bs").pop("externalRef")),
            ({"source_code_hash": 1}, lambda d: el(d, "bs").pop("verifiedUsing")), ({"deployable_uri": 1}, lambda d: el(d, "bf").pop("externalRef")),
            ({"other_identifiers": 1}, lambda d: el(d, "b").pop("externalIdentifier")), ({"security_txt": 1}, lambda d: el(d, "b").pop("externalRef"))]
        for i, (want, change) in enumerate(cases):
            with self.subTest(i=i, want=want):
                d = spdx()
                change(d)
                self.assertEqual(self.lacking(d), want)
        d = spdx()
        put("org", externalIdentifier=[{"type": "ExternalIdentifier", "externalIdentifierType": "urlScheme", "identifier": "https://example.org"}])(d)
        put("br2", to=["https://spdx.org/licenses/MIT"])(d)
        put("doc", creationInfo={"type": "CreationInfo", "specVersion": "3.0.1", "created": "2026-12-29T00:00:00Z", "createdBy": ["https://example.org/sbom/org"]})(d)
        self.assertEqual(self.lacking(d), {})                # written in place

    def test_components_of_every_place(self):
        d = cdx()
        d["metadata"]["component"]["components"] = [cdx_component("inside", "c")]
        d["components"][0]["components"] = [{"type": "file", "name": "deep"}]
        r = self.report(d)["fields"]
        self.assertEqual((r["components"], r["required"]["name"]["found"], r["required"]["sha512"]["missing_in"], r["required"]["dependencies"]["missing_in"]),
                         (4, 4, ["deep@"], ["inside@1.0.0", "deep@"]))
        self.assertEqual(r["required"]["sha512"]["not_required_for"], ["logical component (3.2.2)", "identified component (3.2.4)"])
        d = cdx()
        d["components"] = [{"type": "file", "name": f"f{i}"} for i in range(12)]
        r = self.report(d)["fields"]["required"]["version"]
        self.assertEqual((r["missing"], r["missing_in"]), (12, [f"f{i}@" for i in range(10)]))

    def test_a_referenced_component(self):
        ref = {"type": "library", "name": "other", "version": "2", "manufacturer": {"url": ["https://example.org"]}, "externalReferences": [{"type": "bom", "url": "https://example.org/other.json"}]}
        d = cdx()
        d["components"].append(ref)
        r = self.report(d)
        self.assertEqual((r["complete"], r["fields"]["referenced_components"], r["fields"]["required"]["sha512"]["asked"], r["fields"]["required"]["creator"]["asked"]), (READY, 1, 2, 3))
        d["components"][1].pop("version")
        self.assertEqual(self.report(d)["fields"]["required"]["version"]["missing_in"], ["other@"])
        d = cdx()                                            # the primary component is never a referenced one
        d["metadata"]["component"] = ref
        self.assertEqual(self.report(d)["fields"]["required"]["sha512"]["missing"], 1)
        u = "https://example.org/sbom/"
        d = spdx()
        d["@graph"] = [e for e in d["@graph"] if not e.get("spdxId", "").endswith("/br1")]
        d["@graph"] += [{"type": "software_Sbom", "spdxId": u + "bom2", "creationInfo": "_:ci", "externalRef": [{"type": "ExternalRef", "externalRefType": "buildMeta", "locator": ["https://example.org/x"]}]},
                        {"type": "Relationship", "spdxId": u + "z", "creationInfo": "_:ci", "from": u + "bom2", "relationshipType": "describes", "to": [u + "b"]}]
        r = self.report(d)
        self.assertEqual((r["complete"], r["fields"]["referenced_components"]), (READY, 1))
        d["@graph"][-1]["to"] = [u + "a"]                    # the primary component is never a referenced one
        self.assertEqual(self.report(d)["fields"]["referenced_components"], 0)

    def test_no_primary_component(self):
        d = cdx()
        del d["metadata"]["component"]
        d["dependencies"].pop(0)
        d["compositions"][0]["dependencies"].pop(0)
        self.assertEqual(self.lacking(d), {})
        self.assertIs(self.report(d)["complete"], False)
        d = spdx()
        next(e for e in d["@graph"] if e["type"] == "software_Sbom").pop("rootElement")
        self.assertIs(self.report(d)["fields"]["primary_component"], False)

    def test_below_the_minimum(self):
        d = {"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1, "components": []}
        r = self.report(d)
        self.assertEqual((r["format_minimum_met"], r["fields"], r["complete"]), (False, None, False))

    @NEEDS
    def test_refused(self):
        for change in (lambda d: d["components"][0].update({"bom-ref": "a"}), lambda d: d["components"][0].pop("name"), lambda d: d.update(bomFormat="x")):
            d = cdx()
            change(d)
            with self.assertRaises(ValueError):
                self.report(d)

    def test_not_an_sbom(self):
        for v in ([], "x", None, 7, {"predicate": 1}, {"predicate": []}):
            with self.assertRaises(ValueError):
                self.report(v)

    def test_complete_needs_all_three(self):
        from unittest import mock
        from omega_cra_evol import bsi_fields as b
        real = b.sbom_from_cyclonedx

        def valid(*a, **k):
            r = real(*a, **k)
            r.source["schema_check"] = "conformant to bom-1.6.schema.json"
            return r
        with mock.patch.object(b, "sbom_from_cyclonedx", valid):
            d = cdx()
            self.assertIs(self.report(d)["complete"], True)
            d["components"][0]["version"] = "*"
            self.assertIs(self.report(d)["complete"], False)
            d = cdx()
            d["metadata"].pop("component")
            self.assertIs(self.report(d)["complete"], False)

    def test_an_in_toto_statement(self):
        d = {"_type": "https://in-toto.io/Statement/v1", "subject": [{"name": "x", "digest": {"sha256": "0" * 64}}], "predicateType": "https://cyclonedx.org/bom", "predicate": cdx()}
        self.assertEqual(self.report(d)["complete"], READY)

    @NEEDS
    def test_cli(self):
        with tempfile.TemporaryDirectory() as t:
            def run(d, *extra):
                p = os.path.join(t, "s.json")
                with open(p, "w", encoding="utf-8") as f:
                    f.write(d if isinstance(d, str) else json.dumps(d))
                r = subprocess.run([sys.executable, "-m", "omega_cra_evol.cli", "bsi-fields", p, *extra], capture_output=True, text=True, encoding="utf-8", cwd=t, env=dict(os.environ, PYTHONPATH=ROOT))
                self.assertNotIn("Traceback", r.stderr)
                return r
            r = run(cdx())
            self.assertEqual((r.returncode, json.loads(r.stdout)["complete"]), (0, True))
            d = cdx()
            del d["components"][0]["version"]
            r = run(d)
            self.assertEqual((r.returncode, json.loads(r.stdout)["fields"]["required"]["version"]["missing_in"]), (1, ["lib@"]))
            for bad in ("", "{", "[]", '{"a":1,"a":2}'):
                self.assertEqual((run(bad).returncode, run(bad).stdout), (2, ""))
            r = subprocess.run([sys.executable, "-m", "omega_cra_evol.cli", "bsi-fields", os.path.join(t, "absent")], capture_output=True, text=True, encoding="utf-8", cwd=t, env=dict(os.environ, PYTHONPATH=ROOT))
            self.assertEqual((r.returncode, r.stdout, r.stderr.count("\n")), (2, "", 1))
            d["components"][0].pop("name")
            self.assertNotIn("--allow", run(d).stderr)
            self.assertEqual(sorted(os.listdir(t)), ["s.json"])


class TestWithoutTheSchema(unittest.TestCase):
    def test_not_checked_is_never_complete(self):
        from unittest import mock
        from omega_cra_evol import bsi_fields as b
        real = b.sbom_from_cyclonedx

        def unchecked(*a, **k):
            r = real(*a, **k)
            r.source["schema_check"] = "not checked: jsonschema is not installed"
            return r
        with mock.patch.object(b, "sbom_from_cyclonedx", unchecked):
            r = b.bsi_fields("x.json", json.dumps(cdx()).encode("utf-8"))
        self.assertEqual((r["document_valid"], r["complete"], any(v["missing"] for v in r["fields"]["required"].values())), (False, False, False))

    def test_any_type_anywhere_never_a_crash_never_more(self):
        """without the schema (a document recorded as not checked) a value of a wrong type must be missing, not an error"""
        from omega_cra_evol import bsi_fields as b

        def mutants(doc):
            def paths(x, p=()):
                yield p
                for k, v in (x.items() if isinstance(x, dict) else enumerate(x) if isinstance(x, list) else ()):
                    yield from paths(v, p + (k,))
            for p in list(paths(doc))[1:]:
                for v in (None, 7, "", "zz", [], {}, [[]], [{}], [None]):
                    d = copy.deepcopy(doc)
                    x = d
                    for k in p[:-1]:
                        x = x[k]
                    x[p[-1]] = v
                    yield p, v, d
        n = 0
        for read, doc in ((b._cdx, cdx()), (b._spdx3, spdx())):
            for p, v, d in mutants(doc):
                try:
                    read(d)
                except Exception as e:  # noqa: BLE001
                    self.fail(f"{p} = {v!r}: {type(e).__name__}: {e}")
                n += 1
        self.assertGreater(n, 2000)

    def test_licence_expressions(self):
        from omega_cra_evol.bsi_fields import _licence
        for v in ("MIT", "MIT OR Apache-2.0", "(MIT)", "(MIT AND (Apache-2.0 OR BSD-3-Clause)) OR ISC", "GPL-2.0-only WITH Classpath-exception-2.0", "EPL-1.0+",
                  "LicenseRef-scancode-x", "DocumentRef-a:LicenseRef-b", "((MIT))"):
            self.assertIs(_licence(v), True, v)
        for v in ("", None, 7, "NOASSERTION", "NONE", "our terms", "MIT OR", "OR MIT", "MIT MIT", "(MIT", "MIT)", ")MIT(", "()", "MIT WITH", "(MIT) WITH x", "MIT WITH (x)", "MIT WITH x WITH y",
                  "MIT or ISC", "mit OR x", "MIT) OR (ISC", "MITx", "LicenseRef-", "+", "MIT++", "MIT WITH a/b"):
            self.assertIs(_licence(v), False, v)


if __name__ == "__main__":
    unittest.main()
