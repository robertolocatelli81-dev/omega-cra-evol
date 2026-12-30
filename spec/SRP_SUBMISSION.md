# The record of a submission to the Single Reporting Platform (`cra_srp_submission`)

Version: `cra-srp-submission/1`. Written before the code (29/12/2026); normative for omega-cra-evol from 0.18.0.
The key words MUST, SHOULD and MAY are used as in RFC 2119.

`cra notice` records what was prepared. The submission itself is made by a person on ENISA's Single Reporting Platform
(SRP): a web portal, with no API (SRP FAQ, question 15). This record is what the manufacturer writes down of that
act and of what followed. **It is a declaration of the manufacturer, not a receipt of ENISA or of a CSIRT.** It
proves, as every record of the ledger, that it existed at its place in the chain and has not changed since.

## 1. Sources, and which of them is the law

| what | source | read |
|---|---|---|
| the deadlines, the CSIRT, the intermediate report | Regulation (EU) 2024/2847, Art. 14(2), 14(4), 14(6), 14(7), OJ text, sha256 `fe0cca4a0caec50e7cf5a91432b94a19b211f86be8584fdba56372bdcea571ed`; the English text of Art. 14 is not changed by Regulation (EU) 2025/327 nor by the corrigenda (R(05) and R(08) correct the Slovak Art. 14(6) and the Slovenian Art. 14(7): spec/LEGAL_BASIS.md) | 29/12/2026 |
| the counters, a wrong CSIRT, an outage, closing | ENISA, SRP FAQ, "Updated: 17 November 2026", questions 15, 18, 25, 26 ("How are the 72-hour and Final Report counters calculated?": the page numbers a second question 26, on what CSIRTs do with the information, which is not meant here), 34, sha256 of the page as fetched `7e9d6228b290bcd6a9989d61122e03ae9f230c22fe79d732fc57e02210ecd645` | 29/12/2026 |
| the Notification ID, the three steps, the statuses | ENISA, SRP Assigned Representative User Manual v1.6 (15/12/2026), sha256 `8723ffd58c3c8dbb5b58e9c496073da3996f92a8d0606ee14ed56d01b75be6ed` | 29/12/2026 |

The sha256 of the FAQ page names the bytes read, not a version of the page (three fetches on 29/12/2026 gave the same bytes; the date line is what the weekly check reads).

**The counter of the portal is not the deadline of the law.** Art. 14(2)(b) and 14(4)(b) count 72 hours from the
moment the manufacturer became aware. FAQ question 26: "In the current release, the 72-hour counter displays a due
date/time 48hrs after submission of the 24-hour Early Warning"; it "may be displayed as overdue before 72 hours have
elapsed", and ENISA says the logic will change. An early warning sent 2 hours after awareness has 72 hours in the
law and 50 on the portal. The record keeps both and never takes one for the other: `legal` is computed from the
Regulation, `portal_counter` from the FAQ.

## 2. The record

A ledger entry whose `data` has `kind` `cra_srp_submission`, `schema` `cra-srp-submission/1`, `product_id`,
`product_version`, `event`, the keys of that event, and `record_sha3` (as every record). **Closed**: for each event
the keys are exactly the ones below, at every level; an unknown key, a missing one, another JSON type or a value
outside a list is a reason to refuse the record, both when it is written and when it is read (§5).

Instants are written `YYYY-MM-DDThh:mm:ssZ` (UTC, no fraction, years 0001 to 9999). A **reference** is a string of 1 to 255 characters with no
control character and no space at either end (spec/art14-filing/v0.2 §2.2): ENISA publishes no grammar of the
Notification ID, so none is assumed. A **country** is an ISO 3166-1 alpha-2 code of an EU Member State (Greece is `GR`).

### 2.1 `submitted`

One stage submitted on the portal.

| key | value |
|---|---|
| `notice` | `{entry_idx, notice_id, notice_sha3, drop_sha3, stream, stage}`: the `cra_srp_notice` record of the notice submitted |
| `notification_id` | reference: the Notification ID the portal shows |
| `submitted_utc` | instant of the submission |
| `role` | `manufacturer` or `open_source_steward` |
| `csirt` | `{country, basis}`: the CSIRT designated as coordinator chosen on the portal, and why (§3) |
| `platform_version` | the version the portal shows (`1.6`: two to four numbers of one to four digits, separated by dots), or null: not noted |
| `legal` | §2.2 |
| `portal_counter` | §2.3 |

The stage is one of `early_warning`, `notification`, `final_report`, `intermediate` (Art. 14(6)). `users_informed`
(Art. 14(8)) is not a submission to the platform: refused.

### 2.2 `legal`: computed from the Regulation

| key | value |
|---|---|
| `awareness_utc` | the awareness instant of the notice, or null when it carries none |
| `corrective_available_utc` | the notice's date of availability of a corrective or mitigating measure, or null |
| `notification_submitted_utc` | incident stream, `final_report`: `submitted_utc` of the recorded `notification` with this Notification ID, or null |
| `obligation` | true, false or null: does Art. 14 (for a steward Art. 24(3), from 11 December 2027) apply to an awareness at that instant; null when it depends on the reading of the start day (`cra obligations`) or no awareness is carried |
| `deadline_utc` | the deadline of this stage: 24 h (`early_warning`) or 72 h (`notification`) from awareness; `final_report`: 14 days after the corrective measure (vulnerability), one month after the submission of the notification (incident); null when the instant it runs from is not known, and for `intermediate` (the Regulation sets none) |
| `late` | is `submitted_utc` after `deadline_utc`; null when there is no deadline, or `obligation` is false (a report nobody was obliged to make is not late) |
| `next_stage` | `notification` after `early_warning`, `final_report` after `notification`, else null |
| `next_deadline_utc` | the deadline of the next stage, by the same rules; null when not known |

"Without undue delay" (Art. 14(2), 14(4)) comes before every one of these: `late` false says that the outer limit was
kept, not that there was no undue delay.

**`late` is a count of this tool on two instants the manufacturer declares** (the awareness in the notice, `submitted_utc`): it is
not a finding that the law was or was not kept. The deadline runs from the instant itself, to the second. Regulation (EEC, Euratom) No
1182/71 Art. 3, where it applies, ends a period later (after the hour of the event for 24 and 72 hours; at the end of the last day,
or of the next working day, for 14 days and one month: spec/LEGAL_BASIS.md), so a submission this record calls late by less than that
may be in time under it. Art. 14(2)(b)-(c) and 14(4)(b)-(c) ask for a stage "unless the relevant information has already been
provided": the record cannot know that. When `obligation` is null (it depends on the reading of the start day) `late` is computed as if
the obligation applied.

### 2.3 `portal_counter`: what the portal counts

Null, unless one of these holds, both read in FAQ question 26, for the versions of the portal the FAQ was read
under (`1.4`, `1.6`):

- after `early_warning`: the 72-hour counter, 48 hours after the submission;
- after the `notification` of an incident: the counter of the final report, one month after the submission (FAQ: it starts
  when the corrective or mitigating measures field is filled; the record does not look at that field).

For the final report of a vulnerability FAQ 26 says that no counter is implemented.

Then: `{for_stage, computed_utc, shown_utc, legal_minus_portal_seconds}`. `computed_utc` is null when `platform_version` is null or not one of those
two. `shown_utc` is what the operator read on the portal, or null: not noted. `legal_minus_portal_seconds` is `legal.next_deadline_utc`
minus the counter (`shown_utc`, else `computed_utc`), or null when either is not known: positive, the portal
calls the report overdue that much before the law does.

### 2.4 The other events

| event | keys | what it says |
|---|---|---|
| `platform_unavailable` | `from_utc`, `to_utc` (null: not known, or not over), `csirt_contacted_utc` (or null), `csirt_country` (or null; required with the previous one) | the portal could not be used. FAQ 25: wait and submit when it is back; the CSIRT may be contacted directly, and the submission on the portal is still due. **The Regulation has no rule that moves a deadline for an outage**, so this record moves none |
| `information_request` | `notification_id`, `request_ref` (reference), `received_utc`, `due_utc` (or null: the Regulation sets no deadline) | the CSIRT asked for more (Art. 14(6)) |
| `information_provided` | `notification_id`, `request_ref`, `provided_utc` | the answer to a request recorded before |
| `csirt_status` | `notification_id`, `status` (`valid`, `invalid`, `closed`), `seen_utc` | what the portal showed. Only the CSIRT can close or invalidate (manual 1.6; FAQ 34) |

A record has no field for the content of a request, nor for a person's name, e-mail or account: only what is above.

## 3. The CSIRT and why (Art. 14(7))

| `basis` | the case |
|---|---|
| `main_establishment_decisions` | the Member State where the decisions on the cybersecurity of the products are predominantly taken |
| `main_establishment_employees` | that cannot be determined: the establishment with the highest number of employees in the Union |
| `authorised_representative` | no main establishment in the Union: (a) the authorised representative acting for the highest number of products |
| `importer` | (b) the importer placing on the market the highest number of products |
| `distributor` | (c) the distributor making available the highest number of products |
| `users` | (d) the Member State with the highest number of users |
| `same_as_first_report` | under (d), a later vulnerability or incident reported to the CSIRT of the first report (last subparagraph) |

The tool cannot know whether the basis is true; it records the choice. A submission to the wrong CSIRT can be invalidated and must then be
made again to the right one (FAQ 18).

## 4. Writing (`cra submission`)

`cra submission submitted DROP …` takes the notice from the drop file, which `cra check-notice DROP --ledger L` must verify; the
other events take options only. An instant is given as RFC 3339 with `Z` or an offset that exists (`2026-12-01T11:00:00+01:00`), without a
fraction, and is recorded in UTC; anything else (no zone, `+01:60`, a space around it, a lower-case `t` or `z`) is `form`. Refused, exit 1 and nothing written (the code is in the receipt):

| code | when |
|---|---|
| `drop_not_verified` | the drop file does not verify against this ledger |
| `product` | the notice is recorded for another product or version |
| `stage` | the stage is not submitted to the platform |
| `form` | a value out of its form (§2) |
| `future` | an instant more than 5 minutes after the clock of this machine (`due_utc` excepted) |
| `order` | submitted before awareness, or not after the earlier stage recorded with the same Notification ID; an end before its start; an answer before its request; a status seen before the first submission |
| `already_submitted` | this stage is recorded with this Notification ID (`intermediate` may repeat), or this notice is recorded under another Notification ID that no record says is `invalid` |
| `stream` | the Notification ID is recorded for the other stream |
| `unknown_notification` | no submission of this product is recorded with this Notification ID |
| `unknown_request` | no request with this reference is recorded for this Notification ID |
| `duplicate_request` | the request, or its answer, is recorded already |
| `ledger_record` | a `cra_srp_submission` record already in the ledger is not in the form of §2 |
| `ledger_unreadable` | the ledger is not read or cannot be continued: not JSON lines, not UTF-8, a line that is not a chained entry (`cra submission`; the Python API raises the reader's `ValueError`) |

Recorded, and printed as `findings` (exit 1 with `--strict`):

| code | when |
|---|---|
| `late` | `legal.late` is true |
| `not_yet_obliged` | `legal.obligation` is false |
| `previous_stage_not_recorded` | a `notification` or `final_report` whose earlier stage has no record with this Notification ID (on the portal it is a precondition) |
| `csirt_differs` | another country than in an earlier record of the same Notification ID |
| `no_first_report` | `same_as_first_report`, and no earlier submission to this country is recorded |
| `after_closed_or_invalid` | the last status recorded for this Notification ID is `closed` or `invalid` |
| `prepared_after_submission` | the notice's `generated_utc` is more than 5 minutes after `submitted_utc`: what was submitted was not taken from this file |
| `portal_counter_differs` | shown and computed counter differ by a minute or more: the logic of the portal may have changed (FAQ 26 announces it) |

## 5. Reading

The four verifiers (`cra verify` and the JavaScript, Go and Rust ones) recompute the `record_sha3` of a `cra_srp_submission` as of every kind they
know. The rules of this page are checked in Python only (`omega_cra_evol.srp_submission.check_record`), as those of a notice are: `cra
verify-attestation` applies them to the entry an `art14-filing` v0.3 statement names (spec/art14-filing/v0.3, rule 6). `legal`
and `portal_counter` are recomputed there from the instants the record holds.

A verifier of 0.17.0 or earlier meets a kind it does not know: the entry is in the chain it checks, its
`record_sha3` is not recomputed (verifiers/README.md, "The kind of a record").

## 6. Not covered

Changes made on the portal to a stage already submitted; requests to close or invalidate a notification; the text of a message to or
from the CSIRT; Art. 14(8) (informing the users), which is a stage of the notice.

## 7. Change log

- 1 (29/12/2026): first version.
