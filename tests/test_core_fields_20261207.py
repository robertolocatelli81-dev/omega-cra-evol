# SPDX-License-Identifier: AGPL-3.0-or-later
"""0.14.0 (07/12/2026): every ledger entry carries the five core fields (data, idx, prev_hash, self_hash, ts), `ts` a JSON
string and `data` a JSON object — the rule of cryptovalid-opencore SPEC_EVIDENCE_FORMAT v0.17 §2.1 (verifiers/README.md,
"Core fields"). Measured on 0.13.3 (6e935f8): an entry without `ts` or `data`, or with `data` a list or `ts` a number, its
self_hash recomputed, verified chain_ok and `anchored`. The reason is the FIRST failure of the first broken entry:
`entry <n>: missing_field:<keys>` and/or `bad_type:<keys>` (keys in code-point order; both joined by "; ").
Generative: every non-empty subset of the five fields removed at every position of chains of one and three entries, LF and
CRLF; every wrong JSON type; null; bool idx; duplicate, escaped and look-alike keys; the writer; the pack verifier."""
import importlib
import itertools
import json
import os
import shutil
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
L = importlib.import_module("omega_cra_evol.ledger")
VP = importlib.import_module("omega_cra_evol.verify_pack")   # the MODULE (the package exports a function of the same name)

FIELDS = ("data", "idx", "prev_hash", "self_hash", "ts")   # the rule's list in code-point order, written here, not read from the code
EX = os.path.join(ROOT, "examples", "self_evidence")


def line(e):
    return json.dumps(e, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def chain(n, change=None, at=None):
    """n well-formed entries; `change(e)` applied to entry `at` before its hash; the entries after it chained to it."""
    out, prev = [], L.GENESIS
    for i in range(n):
        e = {"idx": i, "ts": "2026-12-07T00:00:00Z", "prev_hash": prev, "data": {"kind": "note", "i": i}}
        drop_sh = False
        if i == at and change:
            drop_sh = change(e) == "drop_self_hash"
        h = L.entry_hash(e)
        if not drop_sh:
            e["self_hash"] = h
        out.append(e)
        prev = h
    return out


class Base(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="cra-core-")
        self.addCleanup(shutil.rmtree, self.d, ignore_errors=True)
        self.p = os.path.join(self.d, "l.jsonl")

    def write(self, entries=None, text=None, eol="\n"):
        with open(self.p, "wb") as f:
            f.write((text if text is not None else "".join(line(e) + eol for e in entries)).encode("utf-8"))

    def verify(self):
        return L.Ledger(self.p, allow_unlocked=True).verify()


class TestReader(Base):
    def test_well_formed_chains_verify(self):   # positive control
        for n, eol in itertools.product((1, 3), ("\n", "\r\n")):
            self.write(chain(n), eol=eol)
            r = self.verify()
            self.assertTrue(r["chain_ok"], (n, eol, r)); self.assertEqual(r["entries"], n)

    def test_every_subset_of_core_fields_removed_at_every_position(self):
        count = 0
        for k in range(1, len(FIELDS) + 1):
            for drop in itertools.combinations(FIELDS, k):
                for n, eol in itertools.product((1, 3), ("\n", "\r\n")):
                    for at in range(n):
                        def change(e, drop=drop):
                            for f in drop:
                                e.pop(f, None)
                            return "drop_self_hash" if "self_hash" in drop else None
                        self.write(chain(n, change, at), eol=eol)
                        r = self.verify()
                        self.assertFalse(r["chain_ok"], (drop, n, at))
                        self.assertEqual(r["failures"][0], f"entry {at}: missing_field:{','.join(drop)}", (drop, n, at, eol))
                        count += 1
        self.assertEqual(count, 31 * 4 * 2)   # 248 ledgers

    def test_every_wrong_json_type_of_ts_and_data(self):
        bad_ts = (None, 0, -1, 2 ** 53 - 1, True, False, [], ["t"], {}, {"a": "b"})
        bad_data = (None, 0, 7, True, False, "", "x", [], [{}], [1, 2])
        for n in (1, 3):
            for at in range(n):
                for v in bad_ts:
                    self.write(chain(n, lambda e, v=v: e.__setitem__("ts", v), at))
                    self.assertEqual(self.verify()["failures"][0], f"entry {at}: bad_type:ts", (v, at))
                for v in bad_data:
                    self.write(chain(n, lambda e, v=v: e.__setitem__("data", v), at))
                    self.assertEqual(self.verify()["failures"][0], f"entry {at}: bad_type:data", (v, at))
                self.write(chain(n, lambda e: e.update(ts=None, data=None), at))
                self.assertEqual(self.verify()["failures"][0], f"entry {at}: bad_type:data,ts")
                self.write(chain(n, lambda e: (e.pop("ts"), e.__setitem__("data", [])), at))
                self.assertEqual(self.verify()["failures"][0], f"entry {at}: missing_field:ts; bad_type:data")

    def test_the_reason_is_that_of_the_first_broken_entry(self):   # a later core reason never comes before an earlier break
        es = chain(3, lambda e: e.pop("ts"), 2)
        es[0]["data"]["i"] = 99   # changed after its hash: entry 0 breaks for another reason
        self.write(es)
        f = self.verify()["failures"]
        self.assertEqual(f[0], "entry 0: self_hash mismatch", f)
        self.assertIn("entry 2: missing_field:ts", f)
        self.write(chain(3, lambda e: e.pop("idx"), 1))   # the entry's other failures follow its core reason (verifiers/README.md)
        f = self.verify()["failures"]
        self.assertEqual(f[:2], ["entry 1: missing_field:idx", "entry 1: idx None not sequential"], f)

    def test_a_key_outside_the_core_fields_breaks_the_chain_in_the_library_and_the_writer(self):
        """NEMESIS 07/12/2026: the pack verifier named a foreign top-level key (ledger-schema), but Ledger.verify — and so
        `cra check-notice`, `cra verify-attestation --ledger` — said chain_ok, and the writer appended after it."""
        for extra in ({"x": 1}, {"tsa_token": "AAAA"}, {"signer": "00", "signature": "AA"}, {"z": 1, "b": 2}, {"": None}):
            self.write(text="".join(json.dumps(e) + "\n" for e in chain(3, lambda e, extra=extra: e.update(extra), 1)))   # keys as inserted
            v = self.verify()
            self.assertFalse(v["chain_ok"], extra)
            self.assertEqual(v["failures"][0], "entry 1: unknown_field:" + ",".join(sorted(extra)), extra)
            self.assertTrue(L.Ledger(self.p, allow_unlocked=True).verify(closed=False)["chain_ok"], extra)   # the pack verifier's call
            size = os.path.getsize(self.p)
            with self.assertRaises(ValueError) as c:
                L.Ledger(self.p, allow_unlocked=True).append({"kind": "note"})
            self.assertIn("unknown_field:" + ",".join(sorted(extra)), str(c.exception))
            self.assertEqual(os.path.getsize(self.p), size)
        self.write(chain(3, lambda e: (e.update(x=1), e.pop("ts")), 2))   # the core reason stays the entry's first failure
        self.assertEqual(self.verify()["failures"][0:2], ["entry 2: missing_field:ts", "entry 2: unknown_field:x"])

    def test_valid_types_of_other_values_still_verify(self):   # the rule must not refuse too much: content of ts is not checked
        for ts in ("", "t", "not a date", "日本"):
            self.write(chain(3, lambda e, ts=ts: e.__setitem__("ts", ts), 1))
            self.assertTrue(self.verify()["chain_ok"], ts)
        self.write(chain(2, lambda e: e.__setitem__("data", {}), 0))
        self.assertTrue(self.verify()["chain_ok"])

    def test_null_core_field_is_present_not_missing(self):
        for f in ("idx", "prev_hash", "self_hash"):
            es = chain(1)
            es[0][f] = None
            self.write(es)
            r = self.verify()
            self.assertFalse(r["chain_ok"], f)
            self.assertFalse(any("missing_field" in x or "bad_type" in x for x in r["failures"]), (f, r))

    def test_bool_idx_breaks_without_a_core_reason(self):
        for at, v in ((0, False), (1, True), (0, None)):
            self.write(chain(3, lambda e, v=v: e.__setitem__("idx", v), at))
            r = self.verify()
            self.assertFalse(r["chain_ok"], v)
            self.assertFalse(any("missing_field" in x or "bad_type" in x for x in r["failures"]), r)

    def test_duplicate_keys_are_refused(self):
        e = chain(1)[0]
        for dup in (',"ts":"2026-12-07T00:00:00Z"}', ',"t\\u0073":"x"}', ',"data":{}}'):
            self.write(text=line(e)[:-1] + dup + "\n")
            self.assertFalse(self.verify()["chain_ok"], dup)

    def test_escaped_key_is_the_key(self):   # "ts" is "ts" once parsed: present
        e = chain(1)[0]
        self.write(text=line(e).replace('"ts":', '"t\\u0073":') + "\n")
        self.assertTrue(self.verify()["chain_ok"])

    def test_look_alike_key_is_missing(self):
        for alias in ("Ts", "ts ", " ts", "ｔｓ", "tѕ"):
            self.write(chain(1, lambda e, a=alias: e.__setitem__(a, e.pop("ts")), 0))
            self.assertEqual(self.verify()["failures"][0], "entry 0: missing_field:ts", alias)


class TestWriter(Base):
    def test_append_refuses_data_not_an_object_and_ts_not_a_string(self):
        L.Ledger(self.p, allow_unlocked=True).append({"kind": "note"})
        before = open(self.p, "rb").read()
        for data in (None, [], [1], "x", "", 0, 1, True, False):
            with self.assertRaises(ValueError, msg=repr(data)):
                L.Ledger(self.p, allow_unlocked=True).append(data)
        for ts in (1, True, [], {}, b"t"):
            with self.assertRaises(ValueError, msg=repr(ts)):
                L.Ledger(self.p, allow_unlocked=True).append({"kind": "note"}, ts=ts)
        self.assertEqual(open(self.p, "rb").read(), before)
        L.Ledger(self.p, allow_unlocked=True).append({}, ts="2026-12-07T00:00:00Z")   # positive control
        self.assertTrue(self.verify()["chain_ok"])

    def _bad_tail(self, change):
        es = chain(2, change, 1)
        return "".join(line(e) + "\n" for e in es), es

    def test_writer_does_not_continue_a_tail_the_verifiers_refuse(self):
        for change in (lambda e: e.pop("ts"), lambda e: e.pop("data"), lambda e: e.__setitem__("data", [1]),
                       lambda e: e.__setitem__("ts", 5), lambda e: e.__setitem__("ts", None)):
            text, _ = self._bad_tail(change)
            self.write(text=text)
            for f in os.listdir(self.d):
                if f.endswith(L.STATE_SUFFIX):
                    os.remove(os.path.join(self.d, f))
            with self.assertRaises(ValueError):
                L.Ledger(self.p, allow_unlocked=True).append({"kind": "note"})
            self.assertEqual(open(self.p, encoding="utf-8").read(), text)

    def test_writer_refuses_a_bad_line_after_its_own_cached_state(self):
        lg = L.Ledger(self.p, allow_unlocked=True)
        e0 = lg.append({"kind": "note"})
        self.assertTrue(os.path.exists(self.p + L.STATE_SUFFIX))
        e1 = {"idx": 1, "prev_hash": e0["self_hash"], "data": {"kind": "note"}}
        e1["self_hash"] = L.entry_hash(e1)
        with open(self.p, "a", encoding="utf-8") as f:
            f.write(line(e1) + "\n")
        text = open(self.p, encoding="utf-8").read()
        with self.assertRaises(ValueError):
            lg.append({"kind": "note"})
        self.assertEqual(open(self.p, encoding="utf-8").read(), text)

    def test_state_of_an_earlier_writer_is_not_trusted(self):
        """A state file of version 1 (0.13.x, which did not check the core fields) over a ledger with a bad entry: the writer
        reads the whole ledger and refuses. With version 1 still accepted, the append was written (measured on 0.13.3)."""
        import hashlib
        text, es = self._bad_tail(lambda e: e.pop("ts"))
        self.write(text=text)
        raw = text.encode("utf-8")
        with open(self.p + L.STATE_SUFFIX, "w", encoding="utf-8") as f:
            json.dump({"version": 1, "size": len(raw), "sha256": hashlib.sha256(raw).hexdigest(), "n": 2, "lines": 2,
                       "last": es[1]["self_hash"], "first": es[0]["self_hash"]}, f)
        with self.assertRaises(ValueError):
            L.Ledger(self.p, allow_unlocked=True).append({"kind": "note"})
        self.assertEqual(open(self.p, encoding="utf-8").read(), text)


class TestPackVerifier(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="cra-core-pack-")
        self.addCleanup(shutil.rmtree, self.d, ignore_errors=True)
        for n in ("cra_pack.json", "cra.ledger.jsonl"):
            shutil.copy(os.path.join(EX, n), os.path.join(self.d, n))
        shutil.copytree(os.path.join(EX, "cra.ledger.jsonl.sources"), os.path.join(self.d, "cra.ledger.jsonl.sources"))
        self.pack = os.path.join(self.d, "cra_pack.json"); self.led = os.path.join(self.d, "cra.ledger.jsonl")

    def append(self, change):
        with open(self.led, encoding="utf-8") as f:
            last = json.loads(f.read().splitlines()[-1])
        e = {"idx": last["idx"] + 1, "ts": last["ts"], "prev_hash": last["self_hash"], "data": {"kind": "note"}}
        change(e); e["self_hash"] = L.entry_hash(e)
        with open(self.led, "a", encoding="utf-8") as f:
            f.write(line(e) + "\n")
        return e["idx"]

    def layer(self, r, name):
        return next(x for x in r["layers"] if x["layer"] == name)

    def test_positive_control_anchored(self):
        self.append(lambda e: None)
        r = VP.verify_pack(self.pack, self.led)
        self.assertEqual(self.layer(r, "ledger-chain")["status"], "PASS", r)
        self.assertTrue(r["anchored"])

    def test_named_in_ledger_chain_and_state_chain_broken(self):
        for change, why in ((lambda e: e.pop("ts"), "missing_field:ts"), (lambda e: e.__setitem__("data", [1]), "bad_type:data"),
                            (lambda e: (e.pop("data"), e.__setitem__("ts", 3)), "missing_field:data; bad_type:ts")):
            self.setUp()
            n = self.append(change)
            r = VP.verify_pack(self.pack, self.led)
            lc = self.layer(r, "ledger-chain")
            self.assertEqual(lc["status"], "FAIL"); self.assertTrue(lc["detail"].startswith(f"entry {n}: {why}"), lc)
            self.assertFalse(r["ok"]); self.assertFalse(r["anchored"])
            self.assertEqual(r["states"]["ledger_anchor"]["state"], "contradicted")
            self.assertIn("chain_broken", r["states"]["ledger_anchor"]["reasons"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
