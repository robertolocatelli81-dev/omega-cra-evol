# SPDX-License-Identifier: AGPL-3.0-or-later
"""The record of a submission to ENISA's Single Reporting Platform and of what followed (spec/SRP_SUBMISSION.md,
cra-srp-submission/1): a declaration of the manufacturer, never a receipt of ENISA or of a CSIRT.

The deadline of the law (Reg. (EU) 2024/2847 Art. 14: 72 hours from awareness) and the counter of the portal (ENISA FAQ
question 26: 48 hours from the early warning) are both computed and kept apart: `legal` and `portal_counter`."""
from __future__ import annotations

# The names other code may import from this module (provisional tier of API.md: typed, may change in a minor
# release with a changelog note). Everything else here is private. tests/test_api_surface.py keeps the list.
__all__ = [
    "CSIRT_BASES", "CSIRT_STATUSES", "EVENTS", "KIND", "PORTAL_COUNTER_VERSIONS", "SCHEMA", "SCOPE",
    "SubmissionRefused", "check_record", "csirt_status", "information_provided", "information_request",
    "platform_unavailable", "submitted",
]

import hashlib
import json
import os
import re
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Tuple

from .applicability import ROLES, art14_obligation
from .art14_attest import reference_ok
from .canonical import sha3_hex
from .ledger import read_regular
from .locker import EvidenceLocker
from .notice_check import MAX_DROP_BYTES, _parse_json_object, check_notice
from .sbomify_import import EU_MEMBER_STATES
from .srp_notice import STAGES, STREAMS
from .vuln import (CLOCK_SKEW, EARLY_WARNING_HOURS, FINAL_REPORT_DAYS_AFTER_FIX, NOTIFICATION_HOURS, add_months, parse_utc)

KIND = "cra_srp_submission"
SCHEMA = "cra-srp-submission/1"
SCOPE = ("a declaration of the manufacturer about what a person did and read on ENISA's portal: not a receipt of ENISA or of a "
         "CSIRT, not a proof that the notification arrived or was accepted")
CSIRT_BASES = ("main_establishment_decisions", "main_establishment_employees", "authorised_representative", "importer",
               "distributor", "users", "same_as_first_report")          # Art. 14(7)
CSIRT_STATUSES = ("valid", "invalid", "closed")
# the versions of the portal under which question 26 of the FAQ ("In the current release") was read: 17/11 and 29/12/2026
PORTAL_COUNTER_VERSIONS = ("1.4", "1.6")
_COUNTRIES = EU_MEMBER_STATES - {"EL"}      # one code for Greece, the one of ISO 3166-1
_SENT_STAGES = STAGES + ("intermediate",)
_PLATFORM = re.compile(r"[0-9]{1,4}(\.[0-9]{1,4}){1,3}")
_INSTANT = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")
_HEX64 = re.compile(r"[0-9a-f]{64}")


class SubmissionRefused(ValueError):
    """Nothing was written; `code` is one of spec §4."""
    def __init__(self, code: str, detail: str) -> None:
        super().__init__(f"{code}: {detail}")
        self.code, self.detail = code, detail


def _z(d: datetime) -> str:
    return d.astimezone(timezone.utc).replace(microsecond=0, tzinfo=None).isoformat() + "Z"


def _is_instant(v: Any) -> bool:
    from .signing import is_instant
    return type(v) is str and _INSTANT.fullmatch(v) is not None and is_instant(v) and v[:4] != "0000"     # year 0: none in `datetime`, never written


# ── the closed form: key -> test of its value (spec §2) ───────────────────────
def _ref(v: Any) -> bool:
    return reference_ok(v)


def _or_null(test: Any) -> Any:
    return lambda v: v is None or test(v)


def _one_of(allowed: Any) -> Any:
    return lambda v: type(v) is str and v in allowed


def _flag(v: Any) -> bool:
    return v is None or type(v) is bool


def _int(v: Any) -> bool:
    return type(v) is int and abs(v) <= 2 ** 53 - 1


def _hex(v: Any) -> bool:
    return type(v) is str and _HEX64.fullmatch(v) is not None


def _text(v: Any) -> bool:
    return type(v) is str and v != ""


_instant_or_null = _or_null(_is_instant)
_country = _one_of(_COUNTRIES)
_FORMS: Dict[str, Dict[str, Any]] = {
    "submitted": {
        "notice": {"entry_idx": lambda v: _int(v) and v >= 0, "notice_id": _text, "notice_sha3": _hex, "drop_sha3": _hex,
                   "stream": _one_of(STREAMS), "stage": _one_of(_SENT_STAGES)},
        "notification_id": _ref, "submitted_utc": _is_instant, "role": _one_of(ROLES),
        "csirt": {"country": _country, "basis": _one_of(CSIRT_BASES)},
        "platform_version": _or_null(lambda v: type(v) is str and _PLATFORM.fullmatch(v) is not None),
        "legal": {"awareness_utc": _instant_or_null, "corrective_available_utc": _instant_or_null,
                  "notification_submitted_utc": _instant_or_null, "obligation": _flag, "deadline_utc": _instant_or_null,
                  "late": _flag, "next_stage": _or_null(_one_of(STAGES)), "next_deadline_utc": _instant_or_null},
        "portal_counter": {"for_stage": _one_of(STAGES), "computed_utc": _instant_or_null, "shown_utc": _instant_or_null,
                           "legal_minus_portal_seconds": _or_null(_int)}},
    "platform_unavailable": {"from_utc": _is_instant, "to_utc": _instant_or_null, "csirt_contacted_utc": _instant_or_null,
                             "csirt_country": _or_null(_country)},
    "information_request": {"notification_id": _ref, "request_ref": _ref, "received_utc": _is_instant, "due_utc": _instant_or_null},
    "information_provided": {"notification_id": _ref, "request_ref": _ref, "provided_utc": _is_instant},
    "csirt_status": {"notification_id": _ref, "status": _one_of(CSIRT_STATUSES), "seen_utc": _is_instant},
}
EVENTS = tuple(_FORMS)
_HEAD = {"kind": _one_of((KIND,)), "schema": _one_of((SCHEMA,)), "product_id": _text, "product_version": _text,
         "event": _one_of(EVENTS)}


def _form(d: Any, form: Dict[str, Any], where: str = "") -> List[str]:
    if not isinstance(d, dict):
        return [f"{where or 'record'}: not a JSON object"]
    out = [f"{where}{k}: unknown key" for k in sorted(set(d) - set(form), key=str)] + \
          [f"{where}{k}: missing key" for k in sorted(set(form) - set(d))]
    for k, test in form.items():
        if k not in d or (k == "portal_counter" and d[k] is None):
            continue
        if isinstance(test, dict):
            out += _form(d[k], test, f"{where}{k}.")
        elif not test(d[k]):
            out.append(f"{where}{k}: {json.dumps(d[k], default=str)[:80]} is not in its form")
    return out


# ── the two clocks (spec §2.2, §2.3) ──────────────────────────────────────────
def _due(stream: str, stage: str, aware: Optional[datetime], corrective: Optional[datetime],
         notified: Optional[datetime]) -> Optional[datetime]:
    if stage == "early_warning":
        return aware and aware + timedelta(hours=EARLY_WARNING_HOURS)
    if stage == "notification":
        return aware and aware + timedelta(hours=NOTIFICATION_HOURS)
    if stage == "final_report" and stream == "incident":
        return notified and add_months(notified, 1)
    if stage == "final_report":
        return corrective and corrective + timedelta(days=FINAL_REPORT_DAYS_AFTER_FIX)
    return None


def _clocks(stream: str, stage: str, role: str, submitted_utc: str, platform_version: Optional[str], awareness_utc: Optional[str],
            corrective_utc: Optional[str], notified_utc: Optional[str], shown_utc: Optional[str]) -> Tuple[Dict[str, Any], Optional[Dict[str, Any]]]:
    """(legal, portal_counter) from the instants of the record alone: what writes them and what checks them"""
    aware, corrective, notified = (None if x is None else parse_utc(x) for x in (awareness_utc, corrective_utc, notified_utc))
    at = parse_utc(submitted_utc)
    due = _due(stream, stage, aware, corrective, notified)
    obligation = None if awareness_utc is None else art14_obligation(awareness_utc, role, stream)["obligation"]
    nxt = {"early_warning": "notification", "notification": "final_report"}.get(stage)
    next_due = None if nxt is None else _due(stream, nxt, aware, corrective, at if stage == "notification" else None)
    legal = {"awareness_utc": awareness_utc, "corrective_available_utc": corrective_utc, "notification_submitted_utc": notified_utc,
             "obligation": obligation, "deadline_utc": due and _z(due),
             "late": None if due is None or obligation is False else at > due,
             "next_stage": nxt, "next_deadline_utc": next_due and _z(next_due)}
    if not (stage == "early_warning" or (stage == "notification" and stream == "incident")):
        return legal, None
    computed = None
    if platform_version in PORTAL_COUNTER_VERSIONS:
        computed = _z(at + timedelta(hours=48) if stage == "early_warning" else add_months(at, 1))
    counter = shown_utc or computed
    return legal, {"for_stage": nxt, "computed_utc": computed, "shown_utc": shown_utc, "legal_minus_portal_seconds":
                   None if counter is None or next_due is None else int((next_due - parse_utc(counter)).total_seconds())}


def check_record(d: Any) -> List[str]:
    """Why `d` (the `data` of a ledger entry) is not a cra-srp-submission/1 record; [] when it is one. Spec §2, §5."""
    if not isinstance(d, dict):
        return ["record: not a JSON object"]
    event = d.get("event")
    if type(event) is not str or event not in _FORMS:
        return [f"event: {json.dumps(event, default=str)[:80]} is not one of {list(EVENTS)}"]
    out = _form(d, {**_HEAD, **_FORMS[event], "record_sha3": _hex})
    if out:
        return out
    if sha3_hex({k: v for k, v in d.items() if k != "record_sha3"}) != d["record_sha3"]:
        out.append("record_sha3 does not recompute")
    try:
        out += [r.detail for r in _rules(d)]
    except (OverflowError, ValueError) as e:      # an instant whose deadline falls after year 9999
        out.append(f"the deadlines are not computable: {e}")
    return out


def _rules(d: Dict[str, Any]) -> List[SubmissionRefused]:
    """the rules between the values of one record, its form being right"""
    out: List[SubmissionRefused] = []

    def order(a: Optional[str], b: Optional[str], what: str) -> None:
        if a is not None and b is not None and parse_utc(b) < parse_utc(a):
            out.append(SubmissionRefused("order", what))
    if d["event"] == "submitted":
        n, le, pc = d["notice"], d["legal"], d["portal_counter"]
        order(le["awareness_utc"], d["submitted_utc"], "submitted_utc is earlier than awareness_utc")
        order(le["notification_submitted_utc"], d["submitted_utc"], "submitted_utc is earlier than notification_submitted_utc")
        if le["notification_submitted_utc"] is not None and (n["stream"], n["stage"]) != ("incident", "final_report"):
            out.append(SubmissionRefused("form", "notification_submitted_utc: for the final report of an incident only"))
        legal, counter = _clocks(n["stream"], n["stage"], d["role"], d["submitted_utc"], d["platform_version"], le["awareness_utc"],
                                 le["corrective_available_utc"], le["notification_submitted_utc"], pc and pc["shown_utc"])
        if legal != le:
            out.append(SubmissionRefused("form", "legal does not follow from the instants of the record"))
        if counter != pc:
            out.append(SubmissionRefused("form", "portal_counter does not follow from the instants of the record"))
    elif d["event"] == "platform_unavailable":
        order(d["from_utc"], d["to_utc"], "to_utc is earlier than from_utc")
        if (d["csirt_contacted_utc"] is None) != (d["csirt_country"] is None):
            out.append(SubmissionRefused("form", "csirt_contacted_utc and csirt_country go together"))
    elif d["event"] == "information_request":
        order(d["received_utc"], d["due_utc"], "due_utc is earlier than received_utc")
    return out


# ── writing (spec §4) ─────────────────────────────────────────────────────────
def _at(v: Optional[str], name: str, future: bool = False) -> Optional[str]:
    if v is None:
        return None
    try:
        from .signing import is_instant
        if type(v) is not str or not is_instant(v):     # parse_utc alone reads "+01:60" as +02:00, a space around, "t" and "z"
            raise ValueError("an instant as 2026-12-01T10:00:00Z or with its offset, +01:00 (RFC 3339)")
        t = parse_utc(v)
        if t.microsecond:
            raise ValueError("no fraction of a second")
        s = _z(t)
        if not _is_instant(s):
            raise ValueError("not an instant of the years 1 to 9999")
    except (ValueError, TypeError, OverflowError) as e:
        raise SubmissionRefused("form", f"{name}: {e}") from None
    if not future and t > datetime.now(timezone.utc) + CLOCK_SKEW:
        raise SubmissionRefused("future", f"{name}: {s} has not come yet by the clock of this machine")
    return s


def _earlier(lk: EvidenceLocker) -> List[Dict[str, Any]]:
    """the submission records of this product and version, in order; one that is out of form refuses the ledger"""
    out = []
    for e in lk._records():
        if not isinstance(e, dict):
            raise SubmissionRefused("ledger_unreadable", "a line of the ledger is not an entry")
        d = e.get("data")
        if isinstance(d, dict) and d.get("kind") == KIND:
            why = check_record(d)
            if why:
                raise SubmissionRefused("ledger_record", f"entry {e.get('idx')}: {why[0]}")
            if (d["product_id"], d["product_version"]) == (lk.product_id, lk.product_version):
                out.append(d)
    return out


def _of_notification(lk: EvidenceLocker, notification_id: str) -> List[Dict[str, Any]]:
    """the earlier records with this Notification ID; refused when none is a submission"""
    if not reference_ok(notification_id):
        raise SubmissionRefused("form", "notification_id: 1 to 255 characters, no control character, no space at either end")
    mine = [d for d in _earlier(lk) if d.get("notification_id") == notification_id]
    if not any(d["event"] == "submitted" for d in mine):
        raise SubmissionRefused("unknown_notification", f"no submission of {lk.product_id} {lk.product_version} is recorded with "
                                                        f"the Notification ID {notification_id!r}")
    return mine


def _not_before_submission(mine: List[Dict[str, Any]], at: Optional[str], name: str) -> None:
    first = min(d["submitted_utc"] for d in mine if d["event"] == "submitted")
    if at is not None and at < first:       # one form of instant: the order of the strings is that of time
        raise SubmissionRefused("order", f"{name} {at} is earlier than the first submission recorded, {first}")


def _write(lk: EvidenceLocker, event: str, body: Dict[str, Any], findings: Tuple[Dict[str, str], ...] = ()) -> Dict[str, Any]:
    # shortcut: what was read of the ledger and this append are not one step across processes (as for a notice); a second
    # `cra submission` at the same moment could record a stage twice. Upgrade when a ledger has more than one writer.
    rec = {"kind": KIND, "schema": SCHEMA, "product_id": lk.product_id, "product_version": lk.product_version, "event": event, **body}
    bad = _form(rec, {**_HEAD, **_FORMS[event]})
    if bad:
        raise SubmissionRefused("form", "; ".join(bad)[:300])
    try:
        for r in _rules(rec):
            raise r
    except OverflowError as e:
        raise SubmissionRefused("form", f"the deadlines are not computable: {e}") from None
    e = lk._append(rec)
    return {"recorded": e["idx"], "submission": e["data"], "findings": list(findings), "scope": SCOPE}


def submitted(lk: EvidenceLocker, drop_path: str, notification_id: str, submitted_utc: str, role: str, csirt: str, csirt_basis: str,
              platform_version: Optional[str] = None, portal_counter: Optional[str] = None) -> Dict[str, Any]:
    """One stage submitted on the portal: `drop_path` is the drop file of the notice, recorded in this ledger."""
    try:
        raw = read_regular(drop_path, MAX_DROP_BYTES)      # read once: what is checked is what is recorded
    except OSError as e:
        raise SubmissionRefused("drop_not_verified", f"drop file unreadable: {e}") from None
    r = check_notice(drop_path, lk.ledger.path, raw=raw)
    if not r["verified"]:
        raise SubmissionRefused("drop_not_verified", str(r["reasons"][:3]))
    p = _parse_json_object(raw, os.path.basename(drop_path))
    entry = next(e for e in lk._records() if e["data"].get("kind") == "cra_srp_notice" and e["data"].get("notice_id") == p["notice_id"])
    if "product_id" in entry["data"] and (entry["data"]["product_id"], entry["data"]["product_version"]) != (lk.product_id, lk.product_version):
        raise SubmissionRefused("product", f"the notice is recorded for {entry['data']['product_id']!r} {entry['data']['product_version']!r}")
    stream, stage = p["stream"], p["stage"]
    if stage not in _SENT_STAGES:
        raise SubmissionRefused("stage", f"{stage} is not a submission to the platform")
    at = _at(submitted_utc, "submitted_utc")
    shown = _at(portal_counter, "portal counter", future=True)
    assert at is not None
    drop_sha3 = hashlib.sha3_256(raw).hexdigest()
    past = _earlier(lk)
    sent = [d for d in past if d["event"] == "submitted"]
    status: Dict[str, str] = {d["notification_id"]: d["status"] for d in past if d["event"] == "csirt_status"}     # the last one
    ever_invalid = {d["notification_id"] for d in past if d["event"] == "csirt_status" and d["status"] == "invalid"}
    mine = [d for d in sent if d["notification_id"] == notification_id]
    findings: List[Dict[str, str]] = []

    def find(code: str, detail: str) -> None:
        findings.append({"code": code, "detail": detail})
    for d in sent:
        other = d["notification_id"]
        if other != notification_id and d["notice"]["drop_sha3"] == drop_sha3 and other not in ever_invalid:
            raise SubmissionRefused("already_submitted", f"this notice is recorded as submitted under {other!r}, which no record says is invalid")
    for d in mine:
        if d["notice"]["stream"] != stream:
            raise SubmissionRefused("stream", f"{notification_id!r} is recorded for the stream {d['notice']['stream']}")
        if d["notice"]["stage"] == stage and (stage != "intermediate" or d["notice"]["drop_sha3"] == drop_sha3):
            raise SubmissionRefused("already_submitted", f"{stage} is recorded with the Notification ID {notification_id!r}")
        if stage in STAGES and d["notice"]["stage"] in STAGES:
            before = STAGES.index(d["notice"]["stage"]) < STAGES.index(stage)
            if (d["submitted_utc"] >= at) if before else (d["submitted_utc"] <= at):
                raise SubmissionRefused("order", f"{stage} at {at}, {d['notice']['stage']} recorded at {d['submitted_utc']}")

    def case(k: str) -> Optional[str]:
        v = p["fields"].get(k) or (p.get("previous_fields") or {}).get(k)
        return _z(parse_utc(v)) if v else None
    notified = next((d["submitted_utc"] for d in mine if d["notice"]["stage"] == "notification"), None)
    if (stream, stage) != ("incident", "final_report"):
        notified = None
    for name, v, allowed in (("role", role, ROLES), ("csirt", csirt, _COUNTRIES)):
        if v not in allowed:
            raise SubmissionRefused("form", f"{name}: {v!r} is not one of {sorted(allowed)}")
    try:
        legal, counter = _clocks(stream, stage, role, at, platform_version, case("awareness_datetime_utc"),
                                 case("corrective_available_date"), notified, shown)
    except OverflowError as e:
        raise SubmissionRefused("form", f"the deadlines are not computable: {e}") from None
    if shown is not None and counter is None:
        raise SubmissionRefused("form", f"portal counter: ENISA describes none after {stage} of the stream {stream} (FAQ, question 26)")
    if legal["late"]:
        find("late", f"submitted {at}, due {legal['deadline_utc']} (Art. 14, counted from the declared instant itself: spec/SRP_SUBMISSION.md §2.2)")
    if legal["obligation"] is False:
        find("not_yet_obliged", f"no reporting obligation of a {role} for an awareness at {legal['awareness_utc']}")
    needs = {"notification": "early_warning", "final_report": "notification"}.get(stage)
    if needs and not any(d["notice"]["stage"] == needs for d in mine):
        find("previous_stage_not_recorded", f"no {needs} is recorded with the Notification ID {notification_id!r}")
    if any(d["csirt"]["country"] != csirt for d in mine):
        find("csirt_differs", f"{csirt}; recorded before with this Notification ID: {sorted({d['csirt']['country'] for d in mine})}")
    if csirt_basis == "same_as_first_report" and not any(d["csirt"]["country"] == csirt for d in sent):
        find("no_first_report", f"no earlier submission to the CSIRT of {csirt} is recorded")
    if status.get(notification_id) in ("closed", "invalid"):
        find("after_closed_or_invalid", f"the last status recorded for {notification_id!r} is {status[notification_id]}")
    if parse_utc(p["generated_utc"]) > parse_utc(at) + CLOCK_SKEW:
        find("prepared_after_submission", f"the notice was generated at {p['generated_utc']}, after the submission")
    if counter and counter["computed_utc"] and shown and abs((parse_utc(shown) - parse_utc(counter["computed_utc"])).total_seconds()) >= 60:
        find("portal_counter_differs", f"the portal shows {shown}, question 26 of the FAQ gives {counter['computed_utc']}")
    return _write(lk, "submitted", {
        "notice": {"entry_idx": entry["idx"], "notice_id": p["notice_id"], "notice_sha3": p["notice_sha3"], "drop_sha3": drop_sha3,
                   "stream": stream, "stage": stage},
        "notification_id": notification_id, "submitted_utc": at, "role": role, "csirt": {"country": csirt, "basis": csirt_basis},
        "platform_version": platform_version, "legal": legal, "portal_counter": counter}, tuple(findings))


def platform_unavailable(lk: EvidenceLocker, from_utc: str, to_utc: Optional[str] = None, csirt_contacted_utc: Optional[str] = None,
                         csirt: Optional[str] = None) -> Dict[str, Any]:
    """The portal could not be used. No deadline moves: the Regulation has no such rule (spec §2.4)."""
    return _write(lk, "platform_unavailable", {
        "from_utc": _at(from_utc, "from_utc"), "to_utc": _at(to_utc, "to_utc"),
        "csirt_contacted_utc": _at(csirt_contacted_utc, "csirt_contacted_utc"), "csirt_country": csirt})


def information_request(lk: EvidenceLocker, notification_id: str, request_ref: str, received_utc: str,
                        due_utc: Optional[str] = None) -> Dict[str, Any]:
    """The CSIRT asked for more (Art. 14(6)): that it did, never what it asked."""
    mine, at = _of_notification(lk, notification_id), _at(received_utc, "received_utc")
    _not_before_submission(mine, at, "received_utc")
    if any(d["event"] == "information_request" and d["request_ref"] == request_ref for d in mine):
        raise SubmissionRefused("duplicate_request", f"{request_ref!r} is recorded already")
    return _write(lk, "information_request", {"notification_id": notification_id, "request_ref": request_ref, "received_utc": at,
                                              "due_utc": _at(due_utc, "due_utc", future=True)})


def information_provided(lk: EvidenceLocker, notification_id: str, request_ref: str, provided_utc: str) -> Dict[str, Any]:
    """The answer to a request recorded before."""
    mine, at = _of_notification(lk, notification_id), _at(provided_utc, "provided_utc")
    asked = next((d for d in mine if d["event"] == "information_request" and d["request_ref"] == request_ref), None)
    if asked is None:
        raise SubmissionRefused("unknown_request", f"no request {request_ref!r} is recorded for {notification_id!r}")
    if at is not None and at < asked["received_utc"]:
        raise SubmissionRefused("order", f"provided_utc {at} is earlier than the request, {asked['received_utc']}")
    if any(d["event"] == "information_provided" and d["request_ref"] == request_ref for d in mine):
        raise SubmissionRefused("duplicate_request", f"an answer to {request_ref!r} is recorded already")
    return _write(lk, "information_provided", {"notification_id": notification_id, "request_ref": request_ref, "provided_utc": at})


def csirt_status(lk: EvidenceLocker, notification_id: str, status: str, seen_utc: str) -> Dict[str, Any]:
    """What the portal showed: only the CSIRT marks a notification valid or invalid, or closes it."""
    mine, at = _of_notification(lk, notification_id), _at(seen_utc, "seen_utc")
    _not_before_submission(mine, at, "seen_utc")
    return _write(lk, "csirt_status", {"notification_id": notification_id, "status": status, "seen_utc": at})
