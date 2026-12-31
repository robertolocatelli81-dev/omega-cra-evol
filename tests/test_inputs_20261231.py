# SPDX-License-Identifier: AGPL-3.0-or-later
"""31/12/2026 — the member `inputs` (spec/INPUTS.md, cra-inputs/1), written before the code.

- every command x every file, feed and key it reads: the row has the SHA-256 of the bytes that were there, another content gives another
  `inputs`, and the file is opened once (an SBOM twice: record_sbom compares the two readings). The pairs come from the parser: a new option
  that is in no scenario is red;
- a secret, its digest, a path and a file name are in no outcome and in no record;
- what someone else writes to the ledger during a run is seen (`changed`), what the run itself appends is not;
- the form is closed: generative on every key, level and type;
- a ledger with the member verifies as one without; the Python API records what it recorded."""
import argparse, contextlib, copy, hashlib, importlib.util, io, json, os, shutil, sys, tempfile, unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)
from omega_cra_evol import EvidenceLocker, cli, feeds, verify_pack  # noqa: E402
from omega_cra_evol.ledger import Ledger  # noqa: E402
from local_tsa import HAVE_OPENSSL, LocalTsa  # noqa: E402

try:
    from omega_cra_evol import inputs
except ImportError:      # 0.18.0, measured with the same scenarios
    inputs = None

HAVE_CRYPTO = importlib.util.find_spec("cryptography") is not None
FIX = os.path.join(HERE, "fixtures")
SBOMIFY = os.path.join(FIX, "sbomify_4ef6128")
BASE = ("--product", "acme", "--version", "1.0")
AWARE, EW, NID = "2026-12-01T08:00:00Z", "2026-12-01T10:00:00Z", "SRP-2026-000123"
PDF = b"%PDF-1.7\nx"
OPENED, WATCH = [], []


def _hook(event, args):
    if WATCH and event == "open" and isinstance(args[0], str):
        OPENED.append(args[0])


sys.addaudithook(_hook)


def run(*argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            rc = cli.main([str(a) for a in argv])
        except SystemExit as e:
            rc = e.code
    return rc, out.getvalue(), err.getvalue()


def write(path, body):
    with open(path, "wb") as f:
        f.write(body if isinstance(body, bytes) else json.dumps(body).encode())
    return path


def read(path):
    with open(path, "rb") as f:
        return f.read()


def sha(b):
    return hashlib.sha256(b).hexdigest()


def fake_net(url, timeout=0):
    url = url if isinstance(url, str) else url.full_url
    if url == feeds.KEV_URL:
        d = {"catalogVersion": "1", "vulnerabilities": [{"cveID": "CVE-2021-44228"}, {"cveID": "CVE-2026-1"}]}
    elif url == feeds.EUVD_KEV_DUMP:
        d = [{"cveId": "CVE-2021-44228"}, {"cveId": "CVE-2026-1"}]
    else:
        d = {"results": [{"vulns": [{"id": "GHSA-1", "aliases": ["CVE-2020-1"]}]}]}
    return io.BytesIO(json.dumps(d).encode())


class World:
    """one folder with every file the commands read, made with the commands themselves; `at(folder)` works on a copy"""
    def __init__(self, d):
        self.d = d
        j = self.j
        shutil.copy(os.path.join(FIX, "real_tools", "syft-1.52.0_cyclonedx-1.7.json"), j("cdx.json"))
        shutil.copy(os.path.join(FIX, "real_tools", "syft-1.52.0_spdx-2.3.json"), j("spdx.json"))
        write(j("fields.json"), {"title": "t", "awareness_datetime_utc": AWARE})
        write(j("next.json"), {"cve_id": ""})
        for a, b in (("report_s1AfwOnAgUPN.json", "report.json"), ("filing_s1AfwOnAgUPN_early_warning_1.json", "filing.json")):
            shutil.copy(os.path.join(SBOMIFY, a), j(b))
        self.ok(run("sbom", "--ledger", j("l"), *BASE, "--from-cyclonedx", j("cdx.json")), 0, 1)
        self.ok(run("notice", "--ledger", j("l"), *BASE, "--stage", "early_warning", "--fields", j("fields.json"), "--drop", j("dropdir")), 0, 1)
        drop = [f for f in os.listdir(j("dropdir"))][0]
        shutil.move(os.path.join(j("dropdir"), drop), j("notice.json"))
        self.submit = ("submission", "submitted", "--ledger", j("l"), *BASE, j("notice.json"), "--notification-id", NID, "--at", EW, "--role",
                       "manufacturer", "--csirt", "IT", "--csirt-basis", "main_establishment_decisions")
        shutil.copy(j("l"), j("l0"))
        self.ok(run(*self.submit), 0)
        shutil.copy(j("l"), j("l1"))
        self.pack = json.loads(self.ok(run("pack", "--ledger", j("l1"), *BASE, "--out", j("pack.json")), 0))["pack_sha3"]
        if not HAVE_CRYPTO:
            return
        self.pub = {}
        for k in ("k", "tipk", "sealk"):
            self.pub[k] = json.loads(self.ok(run("keygen", j(k)), 0))["public_key_hex"]
        write(j("trust.json"), {"psirt": self.pub["k"]})
        write(j("creds"), b"AWS_ACCESS_KEY_ID=AKIATESTTESTTESTTEST\nAWS_SECRET_ACCESS_KEY=" + b"s" * 40 + b"\n")
        self.ok(run("sbom", "--ledger", j("ltip"), *BASE, "--from-cyclonedx", j("cdx.json"), "--tip-key", j("tipk")), 0, 1)
        os.makedirs(j("with"), exist_ok=True)
        w = os.path.join(j("with"), "p.json")
        shutil.move(j("ltip"), os.path.join(j("with"), "lt"))
        shutil.move(j("ltip") + ".sources", os.path.join(j("with"), "lt.sources"))
        self.ok(run("pack", "--ledger", os.path.join(j("with"), "lt"), *BASE, "--tip-key", j("tipk"), "--out", w), 0)
        self.ok(run("sign", w, "--key", j("k"), "--signer-id", "psirt"), 0)
        seal = json.loads(self.ok(run("seal", "--ledger", j("l1"), *BASE, "--pack-sha3", self.pack, "--seal-key", j("sealk")), 0))
        write(j("prev.json"), seal["seal"])
        if HAVE_OPENSSL:
            import base64
            tsa = LocalTsa(j("tsa"))
            shutil.copy(tsa.ca, j("ca.pem"))
            write(j("s.pdf"), PDF)
            write(j("s.tsr"), base64.b64decode(tsa.token(sha(PDF))))
            shutil.rmtree(j("tsa"))
            self.ok(run("attest", j("notice.json"), "--ledger", j("l1"), "--key", j("k"), "--signer-id", "psirt", "--out", j("att.json"),
                        "--submission", NID, "--evidence", "pdf", j("s.pdf"), j("s.tsr")), 0)
            imp = ("seal", "--ledger", j("l2"), *BASE, "--pack-sha3", self.pack, "--seal-key", j("sealk"))
            shutil.copy(j("l1"), j("l2"))
            tsa = LocalTsa(j("tsa2"))
            shutil.copy(tsa.ca, j("ca2.pem"))
            got = json.loads(self.ok(run(*imp, "--print-imprint"), 0))
            self.token = tsa.token(got["imprint_hex"], token_only=True)
            shutil.rmtree(j("tsa2"))
            shutil.copy(j("l1"), j("l3"))
            self.ok(run("seal", "--ledger", j("l3"), *BASE, "--pack-sha3", self.pack, "--seal-key", j("sealk"), "--ts-source", "rfc3161",
                        "--token-b64", self.token, "--tsa-cert", j("ca2.pem")), 0)

    def j(self, n):
        return os.path.join(self.d, n)

    @staticmethod
    def ok(r, *codes):
        assert r[0] in codes, r
        return r[1]

    def at(self, d):
        w = copy.copy(self)
        shutil.copytree(self.d, d)
        w.d = d
        w.submit = tuple(a.replace(self.d, d) for a in self.submit)
        return w

    def scenarios(self):
        """name -> (command, {input: path, or None when it is not a file}); the last word of the name is free"""
        j, w = self.j, lambda n: os.path.join(self.j("with"), n)
        led = lambda f="l": ("--ledger", j(f), *BASE)   # noqa: E731
        stored = lambda f: w("lt.sources" + os.sep + sha(read(j("cdx.json"))) + ".json")   # noqa: E731
        vuln = ("vuln", *led(), "--id", "CVE-2026-1", "--aware", AWARE, "--allow-overdue")
        s = {
            "sbom cyclonedx": (("sbom", *led(), "--from-cyclonedx", j("cdx.json")), {"--ledger": j("l"), "--from-cyclonedx": j("cdx.json")}),
            "sbom spdx": (("sbom", *led(), "--from-spdx", j("spdx.json")), {"--ledger": j("l"), "--from-spdx": j("spdx.json")}),
            "sbom installed": (("sbom", *led(), "--installed", "pip"), {"--ledger": j("l"), "--installed": None}),
            "vuln vex": ((*vuln, "--vex", j("cdx.json"), "--vex-format", "cyclonedx-sbom"), {"--ledger": j("l"), "--vex": j("cdx.json")}),
            "vuln cisa": ((*vuln, "--source", "cisa_kev"), {"--ledger": j("l"), "cisa_kev": None}),
            "vuln euvd": ((*vuln, "--source", "enisa_euvd"), {"--ledger": j("l"), "enisa_euvd": None}),
            "vex": (("vex", j("cdx.json"), "--format", "cyclonedx-sbom"), {"file": j("cdx.json")}),
            "notice": (("notice", *led(), "--stage", "notification", "--fields", j("next.json"), "--previous", j("fields.json"), "--drop", j("dd")),
                       {"--ledger": j("l"), "--fields": j("next.json"), "--previous": j("fields.json")}),
            "check-notice": (("check-notice", j("notice.json"), "--ledger", j("l")), {"--ledger": j("l"), "drop": j("notice.json")}),
            "submission submitted": (tuple(j("l0") if a == j("l") else a for a in self.submit), {"--ledger": j("l0"), "drop": j("notice.json")}),
            "submission platform-unavailable": (("submission", "platform-unavailable", *led(), "--from", EW), {"--ledger": j("l")}),
            "submission information-request": (("submission", "information-request", *led(), "--notification-id", NID, "--request-ref", "r", "--at",
                                                "2026-12-02T10:00:00Z"), {"--ledger": j("l")}),
            "submission information-provided": (("submission", "information-provided", *led(), "--notification-id", NID, "--request-ref", "r",
                                                 "--at", "2026-12-02T10:00:00Z"), {"--ledger": j("l")}),      # refused: no such request
            "submission csirt-status": (("submission", "csirt-status", *led(), "--notification-id", NID, "--status", "valid", "--at",
                                         "2026-12-02T10:00:00Z"), {"--ledger": j("l")}),
            "import sbomify": (("import", "sbomify", *led(), "--report", j("report.json"), "--filing", j("filing.json"), "--drop-dir", j("dd"),
                                "--source-version", "x"), {"--ledger": j("l"), "--report": j("report.json"), "--filing": j("filing.json")}),
            "bsi-fields": (("bsi-fields", j("cdx.json")), {"sbom": j("cdx.json")}),
            "pack": (("pack", *led(), "--out", j("new.json")), {"--ledger": j("l")}),
            "feeds": (("feeds", "CVE-2026-1"), {"osv": None, "cisa_kev": None, "enisa_euvd": None}),
            "verify": (("verify", j("pack.json"), "--ledger", j("l1")), {"--ledger": j("l1"), "pack": j("pack.json")}),
        }
        if HAVE_CRYPTO:
            kms = ("--aws-kms-key-id", "alias/t", "--aws-region", "eu-south-1", "--aws-creds-file", j("creds"))
            for cmd, (argv, files) in list(s.items()):      # the commands that append take --tip-key
                if cmd in ("sbom cyclonedx", "vuln vex", "notice", "submission submitted", "submission platform-unavailable", "import sbomify", "pack",
                           "submission information-request", "submission information-provided", "submission csirt-status"):
                    s[cmd + " tip"] = ((*argv, "--tip-key", j("tipk")), {**files, "--tip-key": j("tipk")})
            s.update({
                "sign": (("sign", j("pack.json"), "--key", j("k"), "--signer-id", "psirt"), {"pack": j("pack.json"), "--key": j("k")}),
                "sign kms": (("sign", j("pack.json"), "--signer-id", "psirt", *kms), {"pack": j("pack.json"), "--aws-kms-key-id": None, "--aws-creds-file": j("creds")}),
                "verify all": (("verify", w("p.json"), "--trust-store", j("trust.json"), "--log-pubkey", self.pub["tipk"], "--require-sources"),
                               {"pack": w("p.json"), "ledger_file": w("lt"), "--trust-store": j("trust.json"), "--log-pubkey": None,
                                "pack_signature": w("p.json.sig.json"), "signed_tip": w("lt.tip.json"), "source_document": stored(0)}),
                "seal": (("seal", *led("l1"), "--pack-sha3", self.pack, "--tip-key", j("tipk")), {"--ledger": j("l1"), "--tip-key": j("tipk")}),
                "seal renew": (("seal", *led("l1"), "--pack-sha3", self.pack, "--seal-key", j("sealk"), "--renew", j("prev.json")),
                               {"--ledger": j("l1"), "--seal-key": j("sealk"), "--renew": j("prev.json")}),
                "seal imprint": (("seal", *led("l1"), "--pack-sha3", self.pack, "--seal-key", j("sealk"), "--print-imprint"),
                                 {"--ledger": j("l1"), "--seal-key": j("sealk")}),
                "verify-seal": (("verify-seal", "--ledger", j("l1"), "--sealer-pubkey", self.pub["sealk"]), {"--ledger": j("l1"), "--sealer-pubkey": None}),
                "attest": (("attest", j("notice.json"), "--ledger", j("l1"), "--key", j("k"), "--signer-id", "psirt", "--out", j("o")),
                           {"--ledger": j("l1"), "--key": j("k"), "drop": j("notice.json")}),
                "attest kms": (("attest", j("notice.json"), "--ledger", j("l1"), "--signer-id", "psirt", "--out", j("o"), *kms),
                               {"--ledger": j("l1"), "drop": j("notice.json"), "--aws-kms-key-id": None, "--aws-creds-file": j("creds")}),
            })
        if HAVE_CRYPTO and HAVE_OPENSSL:
            s.update({
                "seal tsa": (("seal", *led("l1"), "--pack-sha3", self.pack, "--seal-key", j("sealk"), "--ts-source", "rfc3161", "--token-b64", self.token,
                              "--tsa-cert", j("ca2.pem")), {"--ledger": j("l1"), "--seal-key": j("sealk"), "--tsa-cert": j("ca2.pem")}),
                "verify-seal tsa": (("verify-seal", "--ledger", j("l3"), "--tsa-cert", j("ca2.pem")), {"--ledger": j("l3"), "--tsa-cert": j("ca2.pem")}),
                "attest evidence": (("attest", j("notice.json"), "--ledger", j("l1"), "--key", j("k"), "--signer-id", "psirt", "--out", j("o"),
                                     "--submission", NID, "--evidence", "pdf", j("s.pdf"), j("s.tsr")),
                                    {"--ledger": j("l1"), "--key": j("k"), "drop": j("notice.json"), "--evidence": j("s.pdf"), "--evidence TOKEN": j("s.tsr")}),
                "verify-attestation": (("verify-attestation", j("att.json"), "--trust-store", j("trust.json"), "--drop", j("notice.json"), "--ledger",
                                        j("l1"), "--evidence", j("s.pdf"), "--tsa-cert", j("ca.pem")),
                                       {"envelope": j("att.json"), "--trust-store": j("trust.json"), "--drop": j("notice.json"), "--ledger": j("l1"),
                                        "--evidence": j("s.pdf"), "--tsa-cert": j("ca.pem")}),
            })
        return s


KEYS = ("--key", "--tip-key", "--seal-key", "--aws-creds-file")


class Case(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._t = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls._t.cleanup)
        d = os.path.join(cls._t.name, "w")
        os.makedirs(d)
        cls.world = World(d)
        if HAVE_CRYPTO:
            from test_kms_local_20261115 import FakeKMS
            kms = FakeKMS()
            cls.addClassCleanup(kms.close)
            from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
            cls.kms = kms.key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
            env = mock.patch.dict(os.environ, {"AWS_KMS_ENDPOINT": kms.url})
            env.start()
            cls.addClassCleanup(env.stop)
        net = mock.patch.object(feeds.urllib.request, "urlopen", fake_net)
        net.start()
        cls.addClassCleanup(net.stop)

    def setUp(self):
        self._n = 0
        self._d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self._d, ignore_errors=True)

    def fresh(self):
        self._n += 1
        return self.world.at(os.path.join(self._d, str(self._n)))

    def outcome(self, w, name):
        """(outcome, the ledger records the command added, the files it opened)"""
        argv, files = w.scenarios()[name]
        led = files.get("--ledger")
        before = len(read(led)) if led else 0
        OPENED[:] = []
        WATCH[:] = [1]
        try:
            rc, out, err = run(*argv)
        finally:
            WATCH[:] = []
        self.assertTrue(out.startswith("{"), (name, rc, out, err))
        added = [json.loads(x)["data"] for x in read(led)[before:].splitlines()] if led else []
        return json.loads(out), added, list(OPENED)


@unittest.skipIf(inputs is None, "0.18.0")
class EveryCommandEveryInput(Case):
    FEEDS = {"cisa_kev": feeds.KEV_URL, "enisa_euvd": feeds.EUVD_KEV_DUMP, "osv": feeds.OSV_BATCH}

    def test_the_bytes_that_were_read(self):
        seen, records = set(), 0
        for name in self.world.scenarios():
            with self.subTest(name):
                w = self.fresh()
                files = w.scenarios()[name][1]
                was = {k: read(p) for k, p in files.items() if p}
                r, added, opened = self.outcome(w, name)
                self.assertEqual(inputs.check_inputs(r["inputs"]), [])
                rows = r["inputs"]["read"]
                self.assertEqual({x["input"] for x in rows}, set(files))
                self.assertFalse(any("changed" in x or "partial" in x for x in rows), rows)
                for k, p in files.items():
                    mine = [x for x in rows if x["input"] == k]
                    self.assertEqual(len(mine), 1, (k, mine))
                    if k == "--aws-creds-file":
                        self.assertEqual(mine[0], {"input": k, "withheld": "secret"})
                    elif k in KEYS:
                        self.assertEqual(mine[0], {"input": k, "public_key": w.pub[os.path.basename(p)]})
                    elif p:
                        self.assertEqual(mine[0], {"input": k, "sha256": sha(was[k]), "size_bytes": len(was[k])})
                    elif k in self.FEEDS:
                        body = fake_net(self.FEEDS[k]).getvalue()
                        self.assertEqual(mine[0], {"input": k, "sha256": sha(body), "size_bytes": len(body)})
                    elif k != "--installed":
                        pub = self.kms if k == "--aws-kms-key-id" else w.pub["tipk" if k == "--log-pubkey" else "sealk"]
                        self.assertEqual(mine[0], {"input": k, "public_key": pub})
                    if p and k not in ("--ledger", "ledger_file"):      # read once; record_sbom reads the document again, and compares
                        self.assertEqual([os.path.realpath(x) for x in opened].count(os.path.realpath(p)), 2 if k in ("--from-cyclonedx", "--from-spdx") else 1, (k, opened))
                text = json.dumps(r["inputs"]) + json.dumps([d.get("inputs") for d in added])
                self.assertNotIn(os.path.basename(self._d), text)
                self.assertNotIn(".json", text)
                for d in added:
                    if d["kind"] in ("cra_srp_submission", "cra_pack_anchor"):
                        self.assertNotIn("inputs", d)
                        continue
                    records += 1
                    self.assertEqual(inputs.check_inputs(d["inputs"]), [])
                    self.assertEqual(d["inputs"], {**r["inputs"], "read": [x for x in rows if x["input"] != "--ledger"]})
                seen |= {(name.split()[0], k) for k in files}
        self.assertGreaterEqual(records, 8)
        if HAVE_CRYPTO and HAVE_OPENSSL:
            self.assertEqual(seen, self.pairs())

    def parser(self):
        seen = []

        def stop(p, args=None, namespace=None):
            seen.append(p)
            raise SystemExit(0)
        with mock.patch.object(argparse.ArgumentParser, "parse_args", stop), contextlib.suppress(SystemExit):
            cli.main([])
        return next(a for a in seen[0]._actions if isinstance(a, argparse._SubParsersAction)).choices

    def pairs(self):
        """(command, input) of everything the parser takes that names a file, a service or a key, and of what a command finds by itself"""
        out = {("verify", x) for x in ("ledger_file", "pack_signature", "signed_tip", "source_document")} | \
              {("feeds", x) for x in inputs._FEEDS} | {("vuln", "cisa_kev"), ("vuln", "enisa_euvd"), ("sbom", "--installed"), ("attest", "--evidence TOKEN")}
        for cmd, p in self.parser().items():
            todo = [p]
            for q in todo:
                for a in q._actions:
                    if isinstance(a, argparse._SubParsersAction):
                        todo += a.choices.values()
                        continue
                    if a.dest in cli._FILE_ARGS + ("log_pubkey", "sealer_pubkey", "aws_kms_key_id") and (cmd, a.dest) != ("notice", "drop"):
                        out.add((cmd, a.option_strings[-1] if a.option_strings else a.dest))
        return out

    def test_every_argument_is_put_in_a_list(self):
        """a new option is a file, a flag, or known not to be one: else this is red"""
        no_file = set("""product version support_period_end path alg installed spec_version id aware source status fix_available ew_sent notified
            final_sent component vex_format stream stage divergence_reason notification_id at role csirt csirt_basis platform_version portal_counter
            from_utc to_utc csirt_contacted request_ref due drop_dir source_version template glossary out signer_id aws_region pack_sha3 ts_source
            token_b64 tsa_hash srp_reference filed_at filed_by submission format predicate case_reference ids exploitation_aware vulnerability_aware
            placed_on_market substantially_modified shorter_use_reason update_issued help log_pubkey sealer_pubkey aws_kms_key_id""".split())
        flags = set()
        for cmd, p in self.parser().items():
            todo = [p]
            for q in todo:
                for a in q._actions:
                    if isinstance(a, argparse._SubParsersAction):
                        todo += a.choices.values()
                    elif a.nargs == 0 and a.dest != "help":
                        if cmd not in cli._NO_INPUT:
                            flags.add(a.option_strings[-1])
                    else:
                        self.assertNotEqual(a.dest in cli._FILE_ARGS, a.dest in no_file, (cmd, a.dest))
        self.assertEqual(flags, set(inputs.FLAGS))
        self.assertEqual(len(set(inputs.INPUTS)), len(inputs.INPUTS))
        if HAVE_CRYPTO and HAVE_OPENSSL:
            self.assertEqual({k for _, k in self.pairs()}, set(inputs.INPUTS))

    def test_other_bytes_another_receipt(self):
        """a line end more is the same document to the command, and another file"""
        n = 0
        for name in self.world.scenarios():
            files = self.world.scenarios()[name][1]
            w = self.fresh()
            one = self.outcome(w, name)[0]["inputs"]
            again = self.outcome(self.fresh(), name)[0]["inputs"]
            self.assertEqual(one, again, name)                       # control: the same files, the same `inputs`
            for k in [k for k, p in files.items() if p]:
                with self.subTest(name, input=k):
                    w = self.fresh()
                    path = w.scenarios()[name][1][k]
                    if k == "--aws-creds-file":
                        continue                                     # withheld: the two are not told apart, on purpose
                    if k in KEYS:
                        w.pub = {**w.pub, os.path.basename(path): None}
                        os.remove(path)
                        self.assertEqual(run("keygen", path)[0], 0)
                    else:
                        with open(path, "ab") as f:
                            f.write(b"\n")
                    two = self.outcome(w, name)[0]["inputs"]
                    self.assertNotEqual(one, two)
                    for x in two["read"]:                             # the other files are what they were (a refusal may have read fewer)
                        if x["input"] != k:
                            self.assertIn(x, one["read"])
                    n += 1
        self.assertGreaterEqual(n, 28)

    def test_one_file_given_as_two_inputs(self):
        w = self.fresh()
        f = w.j("next.json")
        rc, out, err = run("notice", "--ledger", w.j("l"), *BASE, "--stage", "notification", "--fields", f, "--previous", f, "--drop", w.j("dd"))
        self.assertEqual({x["input"] for x in json.loads(out)["inputs"]["read"]}, {"--ledger", "--fields", "--previous"}, err)

    def test_a_copy_already_stored_is_not_an_input(self):
        """an import that stopped before its record leaves the documents in <ledger>.sources: the next one compares them"""
        before, w = self.fresh(), self.fresh()
        self.outcome(before, "import sbomify")
        shutil.copytree(before.j("l") + ".sources", w.j("l") + ".sources", dirs_exist_ok=True)
        r, added, _ = self.outcome(w, "import sbomify")
        self.assertTrue(added)
        self.assertEqual({x["input"] for x in r["inputs"]["read"]}, set(w.scenarios()["import sbomify"][1]))

    def test_the_same_file_by_another_spelling_of_its_path(self):
        for name in self.world.scenarios():
            one, w = self.outcome(self.fresh(), name)[0]["inputs"], self.fresh()
            argv, files = w.scenarios()[name]
            given = {p: os.path.join(os.path.dirname(p), ".", "x", "..", os.path.basename(p)) for p in files.values() if p}
            for p in given:
                os.makedirs(os.path.join(os.path.dirname(p), "x"), exist_ok=True)
            rc, out, err = run(*(given.get(a, a) for a in argv))
            self.assertEqual(json.loads(out)["inputs"], one, (name, err))

    def test_no_member_where_nothing_is_read(self):
        w = self.fresh()
        for argv in (("schema",), ("schema", "--template", "early_warning"), ("obligations", "--at", EW)) + ((("keygen", w.j("new")),) if HAVE_CRYPTO else ()):
            rc, out, err = run(*argv)
            self.assertEqual(rc, 0, err)
            self.assertNotIn("inputs", json.loads(out), argv)
        self.assertIsNone(inputs.current())


@unittest.skipIf(inputs is None, "0.18.0")
class Decisions(Case):
    def test_a_flag_that_turns_the_outcome_is_named(self):
        w = self.fresh()
        late = ("vuln", "--ledger", w.j("l"), *BASE, "--id", "CVE-2026-9", "--aware", AWARE, "--exploited")
        rc1, a, _ = run(*late)
        rc2, b, _ = run(*late, "--allow-overdue")
        self.assertEqual((rc1, rc2), (1, 0))
        self.assertEqual((json.loads(a)["inputs"]["flags"], json.loads(b)["inputs"]["flags"]), (["--exploited"], ["--allow-overdue", "--exploited"]))
        self.assertEqual(list(Ledger(w.j("l")).entries())[-1]["data"]["inputs"]["flags"], ["--allow-overdue", "--exploited"])

    def test_the_catalogue_that_confirmed_is_in_the_record(self):
        w = self.fresh()
        _, added, _ = self.outcome(w, "vuln cisa")
        body = fake_net(feeds.KEV_URL).getvalue()
        self.assertEqual(added[0]["inputs"]["read"], [{"input": "cisa_kev", "sha256": sha(body), "size_bytes": len(body)}])

    def test_the_metadata_of_each_installed_package(self):
        from importlib import metadata
        w = self.fresh()
        r, _, _ = self.outcome(w, "sbom installed")
        text = metadata.distribution("pip").read_text("METADATA").encode()
        self.assertEqual([x for x in r["inputs"]["read"] if x["input"] == "--installed"],
                         [{"input": "--installed", "distribution": "pip", "sha256": sha(text), "size_bytes": len(text)}])


@unittest.skipIf(inputs is None, "0.18.0")
class Secrets(Case):
    @unittest.skipUnless(HAVE_CRYPTO, "cryptography needed")
    def test_nothing_of_a_secret_file(self):
        n = 0
        for name in self.world.scenarios():
            w = self.fresh()
            files = w.scenarios()[name][1]
            for k in KEYS:
                if k in files:
                    r, added, _ = self.outcome(w, name)
                    raw = read(files[k])
                    for form in (raw, raw.strip()):
                        for t in (sha(form), hashlib.sha3_256(form).hexdigest(), form.decode().strip()):
                            self.assertNotIn(t, json.dumps(r) + json.dumps(added), (name, k))
                    n += 1
        self.assertGreater(n, 12)

    @unittest.skipUnless(HAVE_CRYPTO, "cryptography needed")
    def test_a_pinned_key_that_matches_nothing_is_not_repeated(self):
        """a seed has the form of a public key: tests/test_secrets.py gives one in its place"""
        w = self.fresh()
        seed = read(w.j("k")).decode().strip()
        p = os.path.join(w.j("with"), "p.json")
        for argv, opt in ((("verify", p), "--log-pubkey"), (("verify-seal", "--ledger", w.j("l1")), "--sealer-pubkey")):
            rc, out, err = run(*argv, opt, seed)
            self.assertEqual(rc, 1, err)
            self.assertNotIn(seed, out + err)
            self.assertIn({"input": opt, "withheld": "unmatched"}, json.loads(out)["inputs"]["read"])
        rc, out, err = run("verify-seal", "--ledger", w.j("l1"), "--sealer-pubkey", seed, "--sealer-pubkey", w.pub["sealk"])
        rows = [x for x in json.loads(out)["inputs"]["read"] if x["input"] == "--sealer-pubkey"]
        self.assertEqual(rows, [{"input": "--sealer-pubkey", "withheld": "unmatched"}, {"input": "--sealer-pubkey", "public_key": w.pub["sealk"]}])

    @unittest.skipUnless(HAVE_CRYPTO, "cryptography needed")
    def test_the_beginning_of_a_secret_read_as_the_ledger(self):
        """a ledger is read up to the line that does not parse: of a key file with two line ends, of credentials, the first line"""
        w = self.fresh()
        seed = read(w.j("k")).strip()
        for body, key in ((seed + b"\n\n", ("--key", w.j("k"))),
                          (read(w.j("creds")), ("--aws-kms-key-id", "alias/t", "--aws-region", "eu-south-1", "--aws-creds-file", w.j("creds")))):
            path = key[-1]
            write(path, body)
            rc, out, err = run("attest", w.j("notice.json"), "--ledger", path, *key, "--signer-id", "psirt", "--out", w.j("o"))
            first = body.splitlines(True)[0]
            for form in (body, first, first.strip()):
                self.assertNotIn(sha(form), out + err)
            self.assertIn({"input": "--ledger", "withheld": "secret"}, json.loads(out)["inputs"]["read"], err)
        # control: a ledger that is not there yet is no beginning of the key
        rc, out, err = run("vuln", "--ledger", w.j("new"), *BASE, "--id", "CVE-2026-1", "--aware", AWARE, "--allow-overdue", "--tip-key", w.j("tipk"))
        self.assertIn({"input": "--ledger", "sha256": sha(b""), "size_bytes": 0}, json.loads(out)["inputs"]["read"], err)

    def test_a_ledger_found_by_the_pack_is_named_as_one(self):
        """its name may end as a signed tip or a signature does"""
        w = self.fresh()
        for n in ("reg.tip.json", "reg.sig.json"):
            d = w.j("found" + n)
            os.makedirs(d)
            led = shutil.copy(w.j("l1"), os.path.join(d, n))
            self.assertEqual(run("pack", "--ledger", led, *BASE, "--out", os.path.join(d, "p.json"))[0], 0)
            rc, out, err = run("verify", os.path.join(d, "p.json"))
            rows = json.loads(out)["inputs"]["read"]
            self.assertEqual((rc, [x["input"] for x in rows]), (0, ["pack", "ledger_file"]), err)
            self.assertEqual(rows[1]["sha256"], sha(read(led)))

    @unittest.skipUnless(HAVE_CRYPTO and HAVE_OPENSSL, "cryptography and openssl needed")
    def test_the_same_bytes_given_as_another_input(self):
        w = self.fresh()
        for other in (w.j("sealk"), shutil.copy(w.j("sealk"), w.j("copy"))):       # the same path, and the same bytes elsewhere
            rec = inputs.Recorder({other: ["file"], w.j("sealk"): ["file"]}, ())
            with inputs.recording(rec):
                from omega_cra_evol.ledger import read_regular
                from omega_cra_evol.longterm import load_seal_key
                read_regular(other)
                load_seal_key(w.j("sealk"))
            self.assertEqual(rec.report()["read"], [{"input": "file", "withheld": "secret"}])


@unittest.skipIf(inputs is None, "0.18.0")
class TheLedgerDuringTheRun(Case):
    def test_another_writer_is_seen(self):
        w = self.fresh()
        argv = ("vuln", "--ledger", w.j("l"), *BASE, "--id", "CVE-2026-1", "--aware", AWARE, "--allow-overdue", "--component", "x", "--allow-not-in-sbom")
        real = EvidenceLocker.match_components
        first = read(w.j("l"))

        def then_another_writes(self_, q):
            r = real(self_, q)
            with inputs.recording(None):
                Ledger(w.j("l")).append({"kind": "x"})
            return r
        with mock.patch.object(EvidenceLocker, "match_components", then_another_writes):
            rc, out, err = run(*argv)
        self.assertEqual(rc, 0, err)
        rows = [x for x in json.loads(out)["inputs"]["read"] if x["input"] == "--ledger"]
        second = b"".join(read(w.j("l")).splitlines(True)[:-1])
        self.assertEqual(rows, [{"input": "--ledger", "sha256": sha(first), "size_bytes": len(first)},
                                {"input": "--ledger", "sha256": sha(second), "size_bytes": len(second), "changed": True}])

    def test_a_ledger_that_does_not_parse_and_one_that_does_not_exist(self):
        w = self.fresh()
        good, bad = read(w.j("l1")), b"{not json}\n"
        write(w.j("l1"), good + bad + b"never read\n")
        rc, out, _ = run("verify", w.j("pack.json"), "--ledger", w.j("l1"))
        self.assertEqual(rc, 1)
        rows = {x["input"]: x for x in json.loads(out)["inputs"]["read"]}
        self.assertEqual(rows["--ledger"], {"input": "--ledger", "sha256": sha(good + bad), "size_bytes": len(good + bad), "partial": True})
        rc, out, _ = run("verify", w.j("absent"), "--ledger", w.j("l1"))
        self.assertEqual((rc, json.loads(out)["inputs"]["read"]), (1, []))
        rc, out, _ = run("vuln", "--ledger", w.j("new"), *BASE, "--id", "CVE-2026-1", "--aware", AWARE, "--allow-overdue")
        self.assertEqual((rc, json.loads(out)["inputs"]["read"]), (0, [{"input": "--ledger", "sha256": sha(b""), "size_bytes": 0}]))


@unittest.skipIf(inputs is None, "0.18.0")
class TheFormIsClosed(unittest.TestCase):
    H = "0" * 64
    RIGHT = (("flags", []), ("read", []), ("partial", True), ("changed", True), ("size_bytes", 7), ("tool_version", "x"), ("distribution", "x"))
    OTHER = (None, True, False, 7, -1, 1.5, "x", "", [], ["x"], {}, {"x": 1})

    def value(self):
        return {"format": "cra-inputs/1", "tool": "omega-cra-evol", "tool_version": "0.19.0", "flags": ["--allow-overdue", "--strict"], "read": [
            {"input": "--ledger", "sha256": self.H, "size_bytes": 0, "partial": True},
            {"input": "--ledger", "sha256": self.H, "size_bytes": 1, "changed": True},
            {"input": "--installed", "sha256": self.H, "size_bytes": 1, "distribution": "pip"},
            {"input": "--key", "public_key": self.H}, {"input": "--seal-key", "public_key": "a" * 4098},
            {"input": "--aws-creds-file", "withheld": "secret"}, {"input": "--fields", "withheld": "secret"},
            {"input": "--log-pubkey", "withheld": "unmatched"}]}

    def test_every_key_level_and_type(self):
        v = self.value()
        self.assertEqual(inputs.check_inputs(v), [])
        n = 0
        for where in ((),) + tuple(("read", i) for i in range(len(v["read"]))):
            def at(x):
                for k in where:
                    x = x[k]
                return x
            for k in at(v):
                x = copy.deepcopy(v)
                del at(x)[k]
                if k not in ("partial", "changed"):      # the two that are there only when they apply
                    self.assertNotEqual(inputs.check_inputs(x), [], (where, k, "missing"))
                for other in self.OTHER:
                    if any(k == a and type(other) is type(b) and other == b for a, b in self.RIGHT):
                        continue
                    x = copy.deepcopy(v)
                    at(x)[k] = other
                    self.assertNotEqual(inputs.check_inputs(x), [], (where, k, other))
                    n += 1
            for new in ("path", "", "SHA256", "__proto__", "tool ", "distribution", "public_key", "withheld"):
                if new in at(v):
                    continue
                x = copy.deepcopy(v)
                at(x)[new] = "pip"
                self.assertNotEqual(inputs.check_inputs(x), [], (where, new))
                n += 1
        self.assertGreater(n, 300)
        for other in self.OTHER:
            self.assertNotEqual(inputs.check_inputs(other), [])

    def test_values_near_the_right_ones(self):
        def bad(edit):
            x = self.value()
            edit(x)
            self.assertNotEqual(inputs.check_inputs(x), [])
        for i, k, y in ((0, "sha256", "A" * 64), (0, "sha256", self.H + "\n"), (0, "sha256", "0" * 63), (0, "size_bytes", 2 ** 53), (0, "input", "ledger"),
                        (0, "partial", 1), (3, "public_key", "0" * 128), (3, "public_key", self.H + "\n"), (5, "withheld", "Secret"), (5, "withheld", "unmatched"), (7, "withheld", "secret"), (3, "input", "/etc/passwd")):
            bad(lambda x: x["read"][i].__setitem__(k, y))
        for tv in ("a/0.19.0", "0.19.0\n", "0.19 0", "9" * 65):
            bad(lambda x: x.__setitem__("tool_version", tv))
        for name in ("/etc/passwd", "a\\b", "pip\n", "a b", "x" * 256):
            bad(lambda x: x["read"][2].__setitem__("distribution", name))
        bad(lambda x: x["read"].append({"input": "--key", "sha256": self.H, "size_bytes": 1}))       # the digest of a key file
        bad(lambda x: x["read"].append({"input": "--trust-store", "sha256": self.H, "size_bytes": 1, "distribution": "pip"}))
        bad(lambda x: x["read"].append(dict(x["read"][0])))
        for flags in (["--strict", "--allow-overdue"], ["--strict", "--strict"], ["--no-such"], ["strict"], ("--strict",)):
            bad(lambda x: x.__setitem__("flags", flags))


class TheRecorderAlone(unittest.TestCase):
    """what no command of the suite reaches twice: the same bytes again, the ledger put back, two options at once"""
    def test_rows_once_changes_named_flags_sorted(self):
        from omega_cra_evol.inputs import Recorder, check_inputs
        a, b = "a" * 64, "b" * 64
        row = lambda d, **more: {"input": "--ledger", "sha256": d, "size_bytes": 1, **more}  # noqa: E731
        r = Recorder({"l": ["--ledger"]}, ["--strict", "--require-sources", "--transitive"])
        r.digest("l", a, 1); r.digest("l", b, 1); r.digest("l", b, 1)        # changed once: the third reading adds nothing
        self.assertEqual(r.report()["read"], [row(a), row(b, changed=True)])
        self.assertEqual(r.report()["flags"], ["--require-sources", "--strict", "--transitive"])
        self.assertEqual(check_inputs(r.report()), [])
        r = Recorder({"l": ["--ledger"]}, [])
        r.digest("l", a, 1); r.own("l", b); r.digest("l", a, 1)                         # our record taken away again: a change
        self.assertEqual(r.report()["read"], [row(a), row(a, changed=True)])
        r = Recorder({}, [])
        r.withheld("--key"); r.withheld("--key"); r.key("--trust-store", a); r.key("--trust-store", a)
        self.assertEqual(r.report()["read"], [{"input": "--key", "withheld": "secret"}, {"input": "--trust-store", "public_key": a}])


class AnInstalledPackage(Case):
    def test_an_old_egg_info_is_read_once(self):
        """importlib.metadata asks for METADATA first, that an egg-info does not have: no row for it, and PKG-INFO read once"""
        w = self.fresh()
        d = w.j("site")
        os.makedirs(os.path.join(d, "old_one.egg-info"))
        info = write(os.path.join(d, "old_one.egg-info", "PKG-INFO"), b"Metadata-Version: 1.2\nName: old-one\nVersion: 1.0\nLicense: MIT\n")
        from importlib import metadata
        real, asked = metadata.PathDistribution.read_text, []        # not the opens: one of pathlib is two events on Python 3.9

        def read_text(dist, name):
            asked.append(name)
            return real(dist, name)
        with mock.patch.object(sys, "path", [d] + sys.path), mock.patch.object(metadata.PathDistribution, "read_text", read_text):
            rc, out, err = run("sbom", "--ledger", w.j("l"), *BASE, "--installed", "old-one", "--transitive")
        self.assertEqual(json.loads(out)["inputs"]["read"][0],
                         {"input": "--installed", "distribution": "old-one", "sha256": sha(read(info)), "size_bytes": len(read(info))}, (rc, err))
        self.assertEqual(asked.count("PKG-INFO"), 1)


class Before(Case):
    def test_the_verdict_does_not_depend_on_it(self):
        """a ledger written with the member (the World) verifies, one of 0.18.0 too (a fixture made before)"""
        w = self.fresh()
        self.assertTrue(verify_pack(w.j("pack.json"), w.j("l1"))["ok"])
        if HAVE_CRYPTO:
            f = os.path.join(FIX, "signed_pack")
            r = verify_pack(os.path.join(f, "p.json"), os.path.join(f, "l.jsonl"))
            self.assertTrue(r["ok"], r)
            self.assertNotIn("inputs", r)

    def test_the_api_records_what_it_recorded(self):
        lk = EvidenceLocker(self.fresh().j("api"), "acme", "1.0")
        from omega_cra_evol import VulnerabilityRecord
        e = lk.record_vulnerability(VulnerabilityRecord(product_id="acme", vuln_id="CVE-2026-1", actively_exploited=True, awareness_utc=AWARE))
        self.assertNotIn("inputs", e["data"])


if __name__ == "__main__":
    unittest.main()
