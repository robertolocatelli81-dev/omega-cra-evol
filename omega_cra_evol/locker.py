# SPDX-License-Identifier: AGPL-3.0-or-later
"""The evidence locker for the EU Cyber Resilience Act: every SBOM, vulnerability record, SRP notice and long-term seal goes into one
hash-chained ledger; the evidence pack commits to the ledger state and is anchored back into it; the pack can be
signed (Ed25519 sidecar) and sealed for the 10-year retention (crypto-agile archive-timestamp chain).

Honest scope, written into every pack: firm-side evidence — it proves that these records existed, in this order,
unchanged since; it is NOT a conformity assessment, NOT CE marking, NOT the official CSIRT/ENISA channel, and a
self-asserted seal is NOT an objective time anchor (RFC 3161 / OpenTimestamps are).
"""
from __future__ import annotations

# The names other code may import from this module (provisional tier of API.md: typed, may change in a minor
# release with a changelog note). Everything else here is private. tests/test_api_surface.py keeps the list.
__all__ = [
    "ATTACHMENT_FORMATS", "EvidenceLocker", "HONEST_SCOPE", "HONEST_SCOPE_MARK", "LEGAL_BASIS", "PACK_KIND",
    "RECORD_KINDS", "RETENTION_YEARS", "SOURCES_SUFFIX", "source_file", "sources_dir",
]

import hashlib
import json
import os
import re
import threading
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .outputs import OutputNotWritten, TipNotWritten, commit_tmp, refuse_directory, write_tmp

from .canonical import deep_recursion, floatfree, sha3_hex
from . import inputs
from .ledger import FileTooLarge, Ledger, NotRegularFile, UnreadableFile, _read_unnoted, read_regular
from .longterm import LongTermEvidence, Signer
from .vex import ATTACHMENT_FORMATS as _ATTACHMENT_FORMATS, check_attachment
from .sbom import INGESTED_FORMATS, MAX_SOURCE_BYTES, SBOMRecord, reingest, resolved_components
from .srp_notice import SRPNotice
from .vuln import VulnerabilityRecord, parse_utc

ATTACHMENT_FORMATS = set(_ATTACHMENT_FORMATS)      # the labels of an attachment; each is checked (spec/VEX.md, 0.13.0)
RETENTION_YEARS = 10
PACK_KIND = "cra_evidence_pack/1"   # frozen: written in every pack since 0.1.0 and checked by the four verifiers; kept across the 0.10.0 rename
LEGAL_BASIS = ("Reg. (EU) 2024/2847 (Cyber Resilience Act): Annex I Part II(1) SBOM; Art. 14(2) actively exploited "
               "vulnerability (early warning 24 h, notification 72 h, final report 14 days after a corrective or mitigating "
               "measure is available); Art. 14(4) severe incident (24 h, 72 h, final report one month after the submission of "
               "the incident notification) — reporting obligations applying from 11 September 2026 (Art. 71); technical "
               "documentation and EU declaration of conformity kept at least 10 years after placing on the market or for the "
               "support period, whichever is longer (Art. 13(13))")
HONEST_SCOPE_MARK = "NOT a conformity assessment"
HONEST_SCOPE = ("firm-side evidence locker: proves that these records existed, in this order, unchanged since (hash chain, "
                "offline-verifiable); it is " + HONEST_SCOPE_MARK + ", NOT CE marking, NOT the official CSIRT/ENISA "
                "channel (the SRP is a human portal), NOT an objective time anchor unless an RFC 3161 / OTS token is attached")
RECORD_KINDS = ("cra_sbom", "cra_vuln", "cra_srp_notice", "cra_longterm_seal", "cra_pack_anchor", "cra_srp_submission")
SOURCES_SUFFIX = ".sources"     # <ledger>.sources/<sha256>.json — the generators' documents, byte-exact, hash-bound in the records


def sources_dir(ledger_path: str) -> str:
    return str(ledger_path) + SOURCES_SUFFIX


def source_file(ledger_path: str, sha256: str) -> str:
    if not re.fullmatch(r"[0-9a-f]{64}", str(sha256)):
        raise ValueError("source sha256 must be 64 hex characters")
    return os.path.join(sources_dir(ledger_path), sha256 + ".json")


# spec/INPUTS.md §1: the records the command writes with the member `inputs` (the keys of a cra_srp_submission are closed)
_WITH_INPUTS = ("cra_sbom", "cra_vuln", "cra_srp_notice", "cra_longterm_seal")


def _bind(entry: Dict[str, Any]) -> Dict[str, Any]:
    entry = floatfree(entry)
    entry["record_sha3"] = sha3_hex(entry)      # content-binding: recomputed by verify()
    return entry


def unread_kinds(entries: List[Any]) -> List[Any]:
    """the `idx` of the entries whose `data.kind` is not a non-empty string (verifiers/README.md, "The kind of a record"): a
    search by kind would pass over them in silence"""
    kinds = [(e.get("idx"), e["data"].get("kind")) for e in entries if isinstance(e, dict) and isinstance(e.get("data"), dict)]
    return [i for i, k in kinds if not isinstance(k, str) or not k]


def _present(v: Any) -> bool:
    return v is not None and str(v).strip() != ""


class EvidenceLocker:
    def __init__(self, ledger_path: str, product_id: str, product_version: str, tip_key: Optional[Tuple[Any, str]] = None,
                 support_period_end: Optional[str] = None, allow_unlocked: bool = False):
        """support_period_end: ISO-8601 instant; the CRA retention is 10 years OR the support period, whichever is
        longer (Art. 13(13)) — recorded in the pack so the seal's renewal horizon is the right one."""
        self.product_id, self.product_version = product_id, product_version
        self.support_period_end = support_period_end
        if support_period_end:
            parse_utc(support_period_end)
        self.tip_key = tip_key
        self.ledger = Ledger(ledger_path, tip_key=tip_key, allow_unlocked=allow_unlocked)
        self._lock = threading.Lock()

    def _append(self, entry: Dict[str, Any]) -> Dict[str, Any]:
        rec = inputs.current()
        if rec is not None and entry["kind"] in _WITH_INPUTS:
            entry = {**entry, "inputs": rec.report(ledger=False)}
        with self._lock:
            try:
                with deep_recursion():
                    return self.ledger.append(_bind(entry))
            except RecursionError:
                raise ValueError("record nests too deep to be serialised: not written") from None

    def record_sbom(self, sbom: SBOMRecord, source_path: Optional[str] = None, store: bool = True, spec_version: str = "1.6") -> Dict[str, Any]:
        """source_path: the generator's document the record was ingested from. Its exact bytes are hashed (SHA-256)
        into the record (the ingest already fingerprinted them; the file must still hash the same now) and copied to
        `<ledger>.sources/<sha256>.json`, so the evidence is the document Syft/Trivy/cdxgen/Yocto produced — the
        record is its index, not its replacement. If the file changed between ingest and record, or the store already
        holds different bytes under that name, the record is refused. store=False keeps the hash but no copy. An
        ingested SBOM without source_path is refused (its record would carry a hash nothing re-verified)."""
        if (sbom.product_id, sbom.product_version) != (self.product_id, self.product_version):
            raise ValueError(f"SBOM is for {sbom.product_id!r} {sbom.product_version!r}, this locker is for {self.product_id!r} {self.product_version!r}")
        cdx = sbom.to_cyclonedx_min(spec_version)
        resolved = len(resolved_components(sbom))
        source = dict(sbom.source)
        raw, created = b"", None
        if source.get("sha256") and source_path is None:
            raise ValueError("this SBOM was ingested from a document: pass source_path so the bytes are re-hashed and stored "
                             "(store=False keeps the hash only) — a record that only LOOKS bound is refused")
        if source_path is not None:
            if not source.get("sha256"):
                raise ValueError("source_path given but this SBOM was not ingested from a document (no fingerprint): "
                                 "a document can only be bound to the index that was read from it")
            try:                                    # read ONCE: the bytes hashed are the bytes stored; a regular file only
                raw = read_regular(source_path, MAX_SOURCE_BYTES)     # (18/11/2026: open() waited forever on a FIFO)
            except FileTooLarge:
                raise ValueError(f"source document exceeds {MAX_SOURCE_BYTES} bytes: refused unread (the verifiers refuse it too)") from None
            except NotRegularFile:
                raise ValueError("source document is not a regular file: refused unread") from None
            fp = {"sha256": hashlib.sha256(raw).hexdigest(), "size_bytes": len(raw), "file": os.path.basename(source_path)}
            if source["sha256"] != fp["sha256"]:
                raise ValueError("source document changed since it was ingested: re-run the ingest on the current file")
            # the index must be a FUNCTION of the bytes stored, not merely co-located with them: re-derive and compare
            fresh = reingest(raw, source_path, str(source.get("format", "")), sbom.product_id, sbom.product_version)
            volatile = {"file"}
            same = (fresh.components == sbom.components and fresh.edges == sbom.edges and fresh.depth == sbom.depth and fresh.product_type == sbom.product_type
                    and {k: v for k, v in fresh.source.items() if k not in volatile} == {k: v for k, v in source.items() if k not in volatile | {"stored_as"}})
            if not same:   # every field the export is built from: components, edges (dependencies), depth (profile label), declared metadata
                raise ValueError("SBOM index does not match the document at source_path (components, edges, depth or declared metadata differ): "
                                 "the record would describe something the stored bytes do not")
            source.update(fp)
        if source_path is not None and store:
            dst = source_file(self.ledger.path, fp["sha256"])
            try:   # the folder of the stored copies: one that cannot be made (a file in its place, a read-only folder)
                os.makedirs(sources_dir(self.ledger.path), exist_ok=True)   # means the copy cannot be stored either: 74
            except OSError as e:
                raise OutputNotWritten(f"{sources_dir(self.ledger.path)}: {e.strerror or e}; nothing was recorded") from None
            if os.path.exists(dst):
                try:                                   # bounded compare: never read an oversized stored file whole,
                    same_bytes = _read_unnoted(dst, len(raw)) == raw     # nor something that is not a regular file
                except UnreadableFile:
                    same_bytes = False
                if not same_bytes:
                    raise ValueError(f"source store already holds different bytes for {fp['sha256'][:16]}…: refusing to overwrite evidence")
            else:
                # a temporary of its own (two concurrent stores of the same document both succeed), whole or not at all:
                # the stored copy is a file this subcommand promises, so a failed write is OutputNotWritten (exit 74),
                # with nothing recorded
                try:
                    commit_tmp(write_tmp(dst, raw), dst)
                except OutputNotWritten as e:
                    raise OutputNotWritten(f"{e}; nothing was recorded") from None
                created = dst
            source["stored_as"] = os.path.basename(dst)
        try:
            return self._append({"kind": "cra_sbom", "product_id": self.product_id, "product_version": self.product_version,
                             "sbom": cdx, "component_count": len(cdx["components"]), "resolved_components": resolved,
                             "source": source,
                             # conservative by design: zero RESOLVED components (a declared-but-NOT-INSTALLED dependency
                             # is not one) never EVIDENCES the Annex I floor, even for a product that truly has no
                             # dependencies (state that in the SBOM's note instead)
                             # and an ingested CycloneDX or SPDX document must be conformant to its official schema
                             # (CHANGELOG, 0.11.0: CycloneDX rules 2/3, SPDX rules 1-4)
                             "sbom_floor_met": resolved > 0 and (source.get("format") not in INGESTED_FORMATS or
                                                                 str(source.get("schema_check", "")).startswith("conformant to "))})
        except Exception:
            if created:                          # undo this call's copy — unless a concurrent record already relies on it (round 11, reviewer 2)
                with self._lock:
                    referenced = any(isinstance(e.get("data"), dict) and isinstance(e["data"].get("source"), dict)
                                     and e["data"]["source"].get("sha256") == fp["sha256"] for e in self.ledger.entries())
                if not referenced:
                    try:
                        os.remove(created)
                    except OSError:
                        pass
            raise

    # ── links between records (spec/RECORD_LINKS.md, 0.13.0) ─────────────
    def _records(self) -> List[Dict[str, Any]]:
        """the ledger entries, to look for records by kind; ValueError when the kind of one cannot be read"""
        entries = list(self.ledger.entries())
        unread = unread_kinds(entries)
        if unread:
            raise ValueError(f"ledger entry idx {unread[0]}: kind is not a non-empty string, so what it records is not known")
        return entries

    def _last_sbom(self) -> Optional[Dict[str, Any]]:
        """the last cra_sbom ledger entry of this product and version, or None"""
        last = None
        for e in self._records():
            d = e.get("data") if isinstance(e, dict) else None
            if (isinstance(d, dict) and d.get("kind") == "cra_sbom" and d.get("product_id") == self.product_id
                    and d.get("product_version") == self.product_version):
                last = e
        return last

    @staticmethod
    def _sbom_components(entry: Dict[str, Any]) -> List[Dict[str, str]]:
        sb = entry["data"].get("sbom")
        comps = sb.get("components") if isinstance(sb, dict) else None
        return [{k: (c.get(k) if isinstance(c.get(k), str) else "") for k in ("name", "version", "purl")}
                for c in (comps if isinstance(comps, list) else []) if isinstance(c, dict)]

    def match_components(self, queries: List[str]) -> Dict[str, Any]:
        """spec/RECORD_LINKS.md §1: each query (a purl, `name` or `name@version`) looked up in the last SBOM record of
        this product and version. ValueError when a query is not a usable string or no SBOM is recorded."""
        if not isinstance(queries, (list, tuple)):   # 18/11/2026: a bare string was split into one query per character
            raise ValueError("component: the queries are a list of strings (a purl, name or name@version each)")
        for q in queries:
            if not isinstance(q, str) or not q.strip() or len(q) > 1024:
                raise ValueError("component: a query is a non-empty string of at most 1,024 characters (a purl, name or name@version)")
        entry = self._last_sbom()
        if entry is None:
            raise ValueError(f"no SBOM recorded for {self.product_id} {self.product_version}: record it with cra sbom first")
        comps = self._sbom_components(entry)
        cut = lambda s, chars: re.split("[" + re.escape(chars) + "]", s, maxsplit=1)[0]   # noqa: E731
        out = []
        for q in queries:
            q = q.strip()
            if q.startswith("pkg:"):
                versioned = "@" in cut(q, "?#")
                m = [c for c in comps if c["purl"] and (cut(c["purl"], "?#") == cut(q, "?#") if versioned
                                                         else cut(c["purl"], "@?#") == cut(q, "?#"))]
            else:
                i = q.rfind("@")
                name, ver = (q[:i], q[i + 1:]) if i > 0 else (q, None)
                m = [c for c in comps if c["name"] == name and (ver is None or c["version"] == ver)]
            out.append({"query": q, "in_sbom": bool(m), "match_count": len(m), "matches": m[:10]})
        d = entry["data"]
        src = d.get("source") if isinstance(d.get("source"), dict) else {}
        return {"affected_components": out,
                "sbom_record": {"idx": entry.get("idx"), "record_sha3": d.get("record_sha3"),
                                "serial_number": d["sbom"].get("serialNumber", "") if isinstance(d.get("sbom"), dict) else "",
                                "source_sha256": src.get("sha256") or ""}}

    def notice_consistency(self, notice: SRPNotice, now: Optional[datetime] = None) -> Dict[str, Any]:
        """spec/RECORD_LINKS.md §2: what the notice says against what this ledger holds. Findings, never a refusal
        (the awareness binding of bind_notice is the refusal); nothing is written."""
        findings: List[Dict[str, str]] = []
        checked: List[str] = []
        ids = sorted({str(notice.case_value(k)).strip() for k in ("cve_id", "euvd_id") if _present(notice.case_value(k))})
        entries = [e.get("data") for e in self._records() if isinstance(e, dict) and isinstance(e.get("data"), dict)]
        if ids:
            checked.append("no_vulnerability_record")
            known = {str(d.get("vuln_id", "")).strip().upper() for d in entries
                     if d.get("kind") == "cra_vuln" and d.get("product_id") == self.product_id}
            for i in ids:
                if i.upper() not in known:
                    findings.append({"code": "no_vulnerability_record",
                                     "detail": f"{i[:80]}: no vulnerability record of {self.product_id} in this ledger "
                                               "(the Art. 14 clock of this notice is not recorded)"})
        try:
            due = notice.deadline_utc()
        except (ValueError, TypeError):
            due = None
        if due:
            checked.append("deadline_passed")
            now = now or datetime.now(timezone.utc)
            if parse_utc(due) < now:
                findings.append({"code": "deadline_passed",
                                 "detail": f"due {due}, prepared {now.isoformat(timespec='seconds')}"})
        pv = notice.fields.get("product_version")
        if _present(pv):
            checked.append("product_version_differs")
            if str(pv).strip() != self.product_version:
                findings.append({"code": "product_version_differs",
                                 "detail": f"the notice says {str(pv)[:80]!r}, the ledger records {self.product_version[:80]!r}"})
        cn = notice.fields.get("component_name")
        entry = self._last_sbom() if _present(cn) else None
        if entry is not None:
            checked.append("component_not_in_sbom")
            text = str(cn).strip().lower()
            tokens = {text} | {t for t in re.split(r"[\s@,;:()]+", text) if t}
            for t in re.split(r"[\s,;:()]+", text):     # 18/11/2026: `@scope/pkg@1.2` is a name and a version, as in §1
                if t.rfind("@") > 0:
                    tokens.add(t[:t.rfind("@")])
                elif t.startswith("@"):
                    tokens.add(t)
            if not any(c["name"].lower() in tokens for c in self._sbom_components(entry) if c["name"]):
                findings.append({"code": "component_not_in_sbom",
                                 "detail": f"{str(cn)[:120]!r}: no component of the SBOM recorded at entry {entry.get('idx')} has "
                                           "that name (names compared, case ignored)"})
        return {"findings": findings, "checked": checked}

    def record_vulnerability(self, rec: VulnerabilityRecord, attachments: Optional[List[Dict[str, Any]]] = None,
                             components: Optional[List[str]] = None) -> Dict[str, Any]:
        """attachments: standard documents embedded content-bound, e.g. [{"format": "cyclonedx-vex", "document": {...}}]
        (formats: ATTACHMENT_FORMATS) — what Dependency-Track/Snyk exchange natively, kept verbatim next to the record.
        From 0.13.0 each document is checked for its declared format (spec/VEX.md, omega_cra_evol.vex.check_attachment):
        one that is not of that format is refused (ValueError `attachment <i> (<label>): <why>`), nothing recorded; the
        entry kept in the record gains `schema_check`. components: queries (purl, `name`, `name@version`) looked up
        in the last SBOM record of this product and version (spec/RECORD_LINKS.md §1): the record gains
        `affected_components` and `sbom_record`; no SBOM recorded is a ValueError."""
        if rec.product_id != self.product_id:
            raise ValueError(f"record is for product {rec.product_id!r}, this locker is for {self.product_id!r}")
        if attachments is not None and not isinstance(attachments, (list, tuple)):
            raise ValueError("attachments: a list of {format, document} objects")
        att = []
        for i, a in enumerate(attachments or []):
            if not isinstance(a, dict):
                raise ValueError(f"attachment {i}: not an object with format and document")
            fmt, doc = a.get("format"), a.get("document")
            if not isinstance(fmt, str) or fmt not in ATTACHMENT_FORMATS or not isinstance(doc, dict):
                raise ValueError(f"attachment {i}: format must be one of {sorted(ATTACHMENT_FORMATS)} and document a JSON object")
            try:
                checked = check_attachment(fmt, doc)
            except ValueError as e:
                raise ValueError(f"attachment {i} ({fmt}): {e}") from None
            with deep_recursion():                # two calls a level: an attachment of 500 levels is over the default limit
                doc = floatfree(doc)
            att.append({"format": fmt, "document": doc, "document_sha3": sha3_hex(doc),
                        **{k: v for k, v in checked.items() if k in ("schema_check", "format_not_met", "format_not_met_examples")}})
        try:
            with deep_recursion():                # a verbatim third-party attachment may nest deeply: bounded by the ledger line rule, never a crash
                body = asdict(rec)
        except RecursionError:
            raise ValueError("record nests too deep to be serialised: not written") from None
        body["event_kind"] = body.pop("kind")     # the record's own kind (vulnerability|incident) must never shadow the ledger kind
        if components is not None and not isinstance(components, (list, tuple)):
            raise ValueError("component: the queries are a list of strings (a purl, name or name@version each)")
        link = self.match_components(list(components)) if components else {}     # refused before anything is written
        return self._append({"kind": "cra_vuln", **body, "deadlines": rec.deadlines(), "overdue": rec.overdue(),
                             "attachments": att, **link})

    def record_notice(self, notice: SRPNotice, drop_result: Optional[Dict[str, Any]] = None,
                      divergence_reason: Optional[str] = None, imported: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """imported: for a notice of cra-srp/3 taken from another tool, what identifies its source in the record
        (`cra import sbomify`: the tool, the sha256 of the filing and report documents kept in <ledger>.sources/, the
        source's own ids). Absent for a notice built here: the record keeps the keys it always had."""
        bound_to = self.bind_notice(notice, divergence_reason)
        # product_id / product_version since 0.8.0: the product the locker records for (art14-filing v0.1 §4.2 rule 3
        # compares them with a statement's `product`); records written before do not carry them
        rec = {"kind": "cra_srp_notice", "product_id": self.product_id, "product_version": self.product_version,
               "stream": notice.stream, "stage": notice.stage,
               "glossary_version": notice.glossary_version,
               "notice_id": notice.notice_id, "notice_sha3": notice.canonical_hash(),
               "complete": notice.complete(), "missing_required": notice.missing(),
               "deadline_utc": notice.deadline_utc(), "drop": drop_result or {"status": "not_written"},
               "bound_vuln_records": bound_to, "awareness_divergence_reason": divergence_reason}
        if imported is not None:
            rec["imported"] = imported
        return self._append(rec)

    def bind_notice(self, notice: SRPNotice, divergence_reason: Optional[str] = None,
                    pending: Tuple[Dict[str, Any], ...] = ()) -> List[Any]:
        """The vulnerability records the notice is bound to (called by `cra notice` BEFORE the drop file is written, so a
        refused binding leaves no file behind). The notice's awareness instant is bound to the vulnerability record already in the chain for the same id
        (cve_id / euvd_id ↔ vuln_id): a different value is refused unless `divergence_reason` declares why — the legal
        clock cannot be moved in a notice without touching the record that started it."""
        # read from the payload, else from the previous stage's payload: since the glossary of 21/10/2026 the awareness
        # instant and the CVE/EUVD ids are early-warning fields only (spec/SRP_FIELDS.md, srp-notice/2 rule 8)
        bound_to, aw = [], notice.case_value("awareness_datetime_utc")
        ids = {str(notice.case_value(k)).strip().upper() for k in ("cve_id", "euvd_id") if notice.case_value(k)}
        latest: Dict[str, Dict[str, Any]] = {}     # the LAST record per vuln_id is the current legal state
        if ids:
            # pending: cra_vuln records about to be appended after the ledger's (an import checks every binding before
            # it writes anything)
            for e in self._records() + [{"data": p} for p in pending]:
                d = e.get("data") if isinstance(e, dict) else None
                if isinstance(d, dict) and d.get("kind") == "cra_vuln" and d.get("product_id") == self.product_id:
                    vid = str(d.get("vuln_id", "")).strip().upper()
                    if vid in ids:
                        latest[vid] = d
            for d in latest.values():
                bound_to.append(d.get("record_id"))
                if not _present(aw):
                    raise ValueError(f"awareness_datetime_utc is absent but the notice refers to {d.get('vuln_id')}: carry the recorded "
                                     f"awareness {d.get('awareness_utc')} (the legal clock cannot be dropped by omission)")
                if parse_utc(str(aw)) != parse_utc(str(d.get("awareness_utc"))) and not divergence_reason:
                    raise ValueError(f"awareness_datetime_utc {aw} differs from the recorded awareness {d.get('awareness_utc')} "
                                     f"of {d.get('vuln_id')} (record {d.get('record_id')}): give divergence_reason or fix the notice")
        return bound_to

    # ── verification with content-binding ────────────────────────────────
    def verify(self) -> Dict[str, Any]:
        r = self.ledger.verify()
        checked, mismatched = 0, 0
        try:
            for e in self._records():
                d = e.get("data", {}) if isinstance(e, dict) else None
                if not isinstance(d, dict) or d.get("kind") not in RECORD_KINDS:
                    continue
                checked += 1
                body = {k: v for k, v in d.items() if k != "record_sha3"}
                if sha3_hex(body) != d.get("record_sha3"):
                    mismatched += 1
        except (ValueError, TypeError, AttributeError, RecursionError) as ex:   # a verdict, never a crash (fail-closed)
            aborted = str(ex)
        else:
            aborted = ""
        r["records_checked"] = checked
        r["record_digests_bound"] = mismatched == 0 and not aborted
        if aborted:   # an aborted scan is stated as such, never as "a digest does not match" (a digest never computed)
            r["chain_ok"] = False
            r["failures"] = (r.get("failures") or []) + [f"record scan aborted: {aborted}"]
        if mismatched:
            r["chain_ok"] = False
            r["failures"] = (r.get("failures") or []) + [f"{mismatched} record(s) whose record_sha3 does not match their content"]
        return r

    # ── evidence pack ─────────────────────────────────────────────────────
    def evidence_pack(self, out_path: str) -> Dict[str, Any]:
        with self._lock:      # snapshot, pack and anchor must be one step: no record may slip in between
            return self._evidence_pack_locked(out_path)

    def _evidence_pack_locked(self, out_path: str) -> Dict[str, Any]:
        refuse_directory(out_path)   # 0.5.0 appended the anchor, then failed to rename the pack over a directory
        v = self.verify()
        if v["entries"] == 0:
            raise ValueError("empty ledger: a pack over zero records would prove nothing (record an SBOM or an event first)")
        if not v["chain_ok"]:
            raise ValueError("ledger does not verify: refusing to write a pack over a broken chain: " + "; ".join(v["failures"][:3]))
        if not re.search(r"\bNOT\b", HONEST_SCOPE):
            raise ValueError("honest_scope must declare a limit")
        counts: Dict[str, int] = {}
        for e in self.ledger.entries():
            d = e.get("data") if isinstance(e, dict) else None
            k = d.get("kind") if isinstance(d, dict) else None
            if isinstance(k, str) and k:
                counts[k] = counts.get(k, 0) + 1
        pack = {"kind": PACK_KIND, "generated_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                "legal_basis": LEGAL_BASIS, "honest_scope": HONEST_SCOPE, "product_id": self.product_id,
                "product_version": self.product_version, "retention_years": RETENTION_YEARS,
                "retention": {"minimum_years": RETENTION_YEARS, "support_period_end_utc": self.support_period_end,
                              "rule": "10 years after placing on the market or the support period, whichever is longer (Art. 13(13))"},
                "ledger_file": Path(self.ledger.path).name, "ledger_entries": v["entries"], "ledger_last_self_hash": v["last_self_hash"],
                "record_counts": counts, "verification": {k: v[k] for k in ("chain_ok", "entries", "records_checked", "record_digests_bound")}}
        pack["pack_sha3"] = sha3_hex(pack)
        tmp = Path(write_tmp(out_path, json.dumps(pack, indent=1, sort_keys=True)))   # unwritable: OutputNotWritten, ledger untouched
        try:
            self.ledger.append(_bind({"kind": "cra_pack_anchor", "anchored_pack_sha3": pack["pack_sha3"], "pack_file": Path(out_path).name}))
        except TipNotWritten as e:            # the anchor IS in the chain: the pack it anchors must not be deleted
            try:
                os.replace(tmp, out_path)
            except OSError as e2:
                raise OutputNotWritten(f"{e}; {out_path}: {e2.strerror or e2}; the anchor of pack_sha3 {pack['pack_sha3']} is in the "
                                       f"ledger and the complete pack stays at {tmp.name}") from None
            raise OutputNotWritten(f"{e}; the anchor of pack_sha3 {pack['pack_sha3']} is in the ledger and the pack is at {out_path}") from None
        except Exception:
            tmp.unlink(missing_ok=True)      # never leave an un-anchored pack on disk
            raise
        try:
            os.replace(tmp, out_path)         # the pack appears only once its anchor is in the chain
        except OSError as e:                  # the anchor is recorded: keep the complete pack where it is and say both
            raise OutputNotWritten(f"{out_path}: {e.strerror or e}; the anchor of pack_sha3 {pack['pack_sha3']} is in the ledger and the "
                                   f"complete pack stays at {tmp.name}") from None
        return pack

    def _longterm_chain(self, pack_sha3: str, previous: Optional[Dict[str, Any]], external_digest: bool) -> LongTermEvidence:
        if not re.fullmatch(r"[0-9a-f]{64}", str(pack_sha3)):
            raise ValueError("pack_sha3 must be a 64-hex SHA3-256 digest")
        if not external_digest:   # by default only a pack ANCHORED in this ledger can be sealed (a seal over nothing is noise)
            anchored = any(isinstance(e, dict) and isinstance(e.get("data"), dict) and e["data"].get("kind") == "cra_pack_anchor"
                           and e["data"].get("anchored_pack_sha3") == pack_sha3 for e in list(self.ledger.entries()))
            if not anchored:
                raise ValueError("digest is not anchored in this ledger (write the pack first, or pass external_digest=True for a foreign digest)")
        lte = LongTermEvidence.from_dict(previous) if previous is not None else LongTermEvidence(evidence_digest=pack_sha3)
        if previous is not None and not lte.records:   # it would be a new chain that says it renews one
            raise ValueError("previous seal has no record: nothing to renew")
        if lte.evidence_digest != pack_sha3:
            raise ValueError("previous seal is over a different digest")
        return lte

    def longterm_anchor_imprint(self, pack_sha3: str, alg: str = "ed25519", previous: Optional[Dict[str, Any]] = None,
                                key: Optional[Tuple[Any, str]] = None, external_digest: bool = False,
                                tsa_hash: str = "sha256") -> str:
        """The hex digest a TSA must stamp for the next `seal_longterm(..., ts_source="rfc3161")` with the same arguments
        (spec/TIME_ANCHOR.md §2, §4). Needs the sealing key (`key`, or the locker's tip key): an ephemeral key is made at
        seal time and cannot be known before."""
        k = key if key is not None else (self.tip_key if (alg == "ed25519" and self.tip_key is not None) else None)
        if k is None:
            raise ValueError("the anchor imprint names the sealing key: give key= or a locker with a tip key (an ephemeral key "
                             "is made at seal time)")
        return self._longterm_chain(pack_sha3, previous, external_digest).anchor_imprint(Signer(alg, key=k), tsa_hash=tsa_hash)

    def seal_longterm(self, pack_sha3: str, alg: str = "ed25519", ts_source: str = "asserted",
                      t: Optional[float] = None, previous: Optional[Dict[str, Any]] = None,
                      key: Optional[Tuple[Any, str]] = None, token_b64: Optional[str] = None,
                      external_digest: bool = False) -> Dict[str, Any]:
        """Seal (or RENEW, with `previous` = the last seal dict from the ledger) the pack digest. The signing key is the
        locker's log key by default (identity = the key that signs the chain tip); with no key at all the seal is
        ephemeral and says so. ts_source != "asserted" requires the token; an "rfc3161" token stamps the record's anchor
        imprint (`longterm_anchor_imprint`, spec/TIME_ANCHOR.md) and gives the record its time (`t` None or its genTime).
        Nothing here VERIFIES a time token: the record carries it for the verifier's temporal oracle
        (omega_cra_evol.time_anchor.make_timestamp_trust_fn)."""
        lte = self._longterm_chain(pack_sha3, previous, external_digest)
        k = key if key is not None else (self.tip_key if (alg == "ed25519" and self.tip_key is not None) else None)
        signer = Signer(alg, key=k)
        if t is None and ts_source != "rfc3161":   # an rfc3161 record's time is its token's genTime
            t = datetime.now(timezone.utc).timestamp()
        lte.seal(signer, t=t, ts_source=ts_source, token_b64=token_b64)
        d = lte.to_dict()
        self._append({"kind": "cra_longterm_seal", "lte": d, "chain_len": len(lte.records), "renewal": previous is not None,
                      "time_anchor": ts_source, "time_anchor_verified_here": False, "signer_ephemeral": signer.ephemeral,
                      "signer_pub": signer.pub})
        return d

