# SRP field schema (Art. 14 notifications)

Current glossary: ENISA CRA SRP Glossary, page "Version 1.8. Last update: 21 December 2026", read 2026-12-23
(https://www.enisa.europa.eu/topics/product-security/single-reporting-platform-srp/cra-srp-glossary2; raw page sha256
`8b03097c47e07d31db0a4e7e92e7626593e1c8bbe5a41b7e1615483f95e71bf5`), table extracted with `scripts/srp_glossary.py`
into `spec/sources/enisa_srp_glossary_20261223.json`. A notice built today records
`"glossary_version": "enisa_srp_glossary_20261223"`. The per-stage codes in the tables at the end are DERIVED from the
vendored snapshots by `tests/test_srp_glossary_16.py`, `tests/test_srp_glossary_17.py` and
`tests/test_srp_glossary_18.py` (the tests fail if the module and a snapshot disagree).

Field names are ours (snake_case) and map 1:1 to the glossary rows, with one exception since the glossary 1.8: row i31
is two fields, the choice `suspected_malicious` and the description it shows, `suspected_malicious_description`. `manufacturer_name` is system-generated in the
portal; here it is a plain field so the payload is self-contained. The SRP is a web portal
(https://portal.cra-srp.enisa.europa.eu/, EU Login + MFA, Assigned Representative role); ENISA's FAQ says no API is
provided at the initial release. This tool builds and checks the payload per stage and writes a dry-run drop file;
submission is a human act.

## Glossary versions

ENISA's page number is not an identifier: the tables of 10/09/2026 and of 25/09/2026 were both published as
"Version 1.3" and differ by one row (measured). A version is therefore named by the vendored snapshot.

| `glossary_version` | page | read | numbered rows | rules | used by |
|---|---|---|---|---|---|
| `enisa_srp_glossary_20260915` | "Version 1.3. Last update: 10 September 2026" (line read on the copy of 20/09/2026, whose table equals this snapshot byte for byte) | 2026-09-15 | 39 | `srp-notice/1` | cra-evidence 0.1.0 – 0.3.3 |
| `enisa_srp_glossary_20260929` | "Version 1.3. Last update: 25 September 2026" | 2026-09-29 | 40 (+v26a) | `srp-notice/1` | cra-evidence 0.4.0 – 0.6.0 |
| `enisa_srp_glossary_20261010` | "Version 1.4. Last update: 01 October 2026" | 2026-10-10 | 42 (+40, +41) | history only: no notice was built under it | — |
| `enisa_srp_glossary_20261112` | "Version 1.6. Last update: 21 October 2026" | 2026-11-12 | 43 (+7a) | `srp-notice/2` | omega-cra-evol 0.7.0 – 0.13.3 |
| `enisa_srp_glossary_20261130` | "Version 1.7. Last update: 27 November 2026" | 2026-11-30 | 43 | `srp-notice/2` | omega-cra-evol 0.14.0 – 0.15.0 |
| `enisa_srp_glossary_20261223` | "Version 1.8. Last update: 21 December 2026" | 2026-12-23 | 43 | `srp-notice/2` | from this change on |

What changed from 20261130 to 20261223 (measured row by row on the two snapshots by `scripts/srp_glossary.py check`:
8 differences with the version line; same rows, same order, same stage cells, no notes outside the table):
- Row i31 "Incident is suspected of unlawful or malicious acts": "Expected format" passes from "Free text" to
  "Select one: Yes/Unknown/No", and the guidance reads: "Select "Yes" when available evidence indicates intentional
  unlawful or malicious activity. If "Yes" is selected, a mandatory description free-text field is displayed and must
  be completed by the user. Select "Unknown" while the cause remains unresolved. If "Unknown" is selected, an optional
  description free-text field is displayed and can be completed by the user. Select "No" when the event is assessed as
  non-malicious. If "No" is selected, the description field is hidden." (The "max. 255 characters" of 1.7 is gone; the
  description has no stated maximum.) Here: `suspected_malicious` is `enum` ['Yes', 'Unknown', 'No'], exactly these
  strings (a free text such as "Yes - stolen credentials", accepted under 1.6 and 1.7, is refused with the reason); the
  description is the field `suspected_malicious_description` (row i31, the stage cells of i31, text without maximum).
  With "Yes" it is required (absent: the notice is incomplete and names it in `missing_required`); with "Unknown" it is
  optional; with "No", or with no choice in this payload, it is refused ("shown only when suspected_malicious is one of
  ['Yes', 'Unknown']"). At 72 h it is copied from the previous stage like i31 ("By default copied from previous step, or
  updated"), except when this payload gives another choice than the previous stage: then the earlier description is not
  copied (with "No" it would be refused; with "Yes" a new description is needed). `previous_fields` is the earlier
  payload as given: there the value of i31 is checked for its JSON type only, and against the three strings when it is
  copied into `fields` (72 h, no choice in this payload). So an early warning recorded under 1.7 with a free text is
  followed under 1.8 by a 72 h notification that gives the choice (and, with "Yes", the description); without a choice
  of its own that notification is refused, with the value named.
- Rows v26, v26a, i37, i38: the meaning gains "All computations and sorting performed by SRP will always take in
  account UTC format." No rule changes: dates are kept with their offset and deadlines are computed in UTC, as under 1.7
  (see "Dates and time zones").
- Row 7a: the meaning gains "Field locked for editing after the first submission." No rule changes: 7a is a field of the
  early warning only (N/A at 72 h and at the final report) since 21/10/2026.

What changed from 20261112 to 20261130 (measured row by row on the two snapshots by `scripts/srp_glossary.py check`;
same rows, same order, same stage cells, no notes outside the table):
- Row 13 "Mitigating measure expected shortly": "Expected format" passes from `Select one: "Yes" or "No"` to
  `Select one: "Yes", "No", "Already exists"`; the meaning gains "or already is" and the guidance "Select "Already
  exists" in the appropriate case". The field takes the three values (`enum` ['Yes', 'No', 'Already exists']).
- Rows v26, v26a, i37, i38: the label ends with "(timezone derived from settings)" where v26a, i37 and i38 ended with
  "(UTC time)" and v26 had no zone. The examples still read "2026-08-24 09:15 UTC" and the "Expected format" is still
  "Date and time". No row of 20261130 declares a date UTC (v22 never did). See "Dates and time zones" below.

What changed from 20260929 to 20261112 (measured row by row on the two snapshots; every row present in 20260929 is
still present, in the same order):
- New rows: **7a** "Additional Information" (Both; Optional / N/A / N/A; max. 255 characters), **40** "AR Note" and
  **41** "CSIRT Note" (Both; Optional at every stage; in a second "Common fields" section after the incident rows). 40
  and 41 first appeared in the page of 01/10/2026; 7a in the page of 21/10/2026.
- Renamed labels (the field and its meaning are kept): 1 "Notification type (Actively Exploited Vulnerability/Severe
  Incident)", 5 "Member States where product available (CSIRT Designated as Coordinator and Concerned CSIRTs)", 11
  "End of the support indicator", v24 "Description of the severity of the vulnerability", v25 "Description of the
  impact of the vulnerability", v26 and i37 without the footnote marks [1]/[2], v28 "Particularly Exceptional
  Circumstances (PEC)". Our field names do not change.
- 72 h and final report: rows 1–14 (without 7a), v19, v20 and v26 pass from "By default copied from previous step, or
  updated" to **N/A** at both stages; 15, v21, i31, i32 and i39 pass to N/A at the final report; 18 at the final report
  passes from Optional to N/A; v26a passes to "By default copied from previous step" at 72 h and N/A at the final report;
  i37 passes from Required to N/A at 72 h and to N/A at the final report; **i38 passes from Required to Optional at
  72 h** and to N/A at the final report; v30 passes to N/A at the early warning and the final report.
- Conditional cells: v22 "Optional(after completion of v17)" at the early warning and "Optional (after completion of
  v17)" at 72 h; v29 "Optional upon PEC activation" and v30 "Optional under PEC activation" at 72 h.
- v26 and i37 at the early warning read "Mandatory" instead of "Required".
- i31 "Expected format" passes from "Select one: Yes, No, Unknown" to "Free text" ("Mention "Yes" … "No" … or
  "Unknown" … Provide additional information, if available (max. 255 characters)").

## Reading the glossary cells

| glossary cell | code | meaning here |
|---|---|---|
| Required, Mandatory | **R** | must be present at this stage, or the notice is incomplete |
| Optional | **O** | may be present |
| Required if such information available | **A** | the manufacturer's call; never counted as missing |
| By default copied from previous step, or updated; By default copied from previous step | **C** | copied from the previous stage's payload (`previous_fields`, `cra notice --previous`) when this payload does not carry it; may be given here |
| N/A | **-** | not a field of this stage |
| Optional(after completion of v17), Optional (after completion of v17) | **O** + condition `user_measures` | may be present only when v17 is present in this payload or the previous one |
| Optional upon PEC activation, Optional under PEC activation | **O** + condition `particular_exceptional_circumstances` | may be present only when v28 is present and non-empty in this payload |

"Mandatory" is read as Required (ENISA's FAQ 16 itself calls the conditional category "mandatory if the information is
available"; the same FAQ describes carried-forward fields as "carried forward from a previous reporting stage and, when
applicable, updated", the reading of C above): the two rows that carry it (v26, i37: the awareness instant at the early warning)
were "Required" in every earlier version, and the glossary spells the conditional category "Required if such
information available". A cell text not in this table is not guessed: the derivation test fails on it, and so does
the drift check (`scripts/srp_glossary.py check`).

## Dates and time zones (glossaries `enisa_srp_glossary_20261130`, `enisa_srp_glossary_20261223`)

The portal reads the date fields in "the timezone derived from settings", the reporter's portal settings. ENISA's
"SRP – AR User Manual" version 1.4 (November 2026, 57 pages, linked from the manual's page "Last updated: 17 November
2026"; read 30/11/2026), chapter 4, general notes: "To review the Time Zone, access the settings" and "You can toggle on
the automatic set based on your location and save. This way, the time zone will be automatically detected based on your
location." The zone is a setting of each user and may follow the user's location; this tool cannot read it. (The manual
version 1.1 of September, 55 pages, which the SRP page still linked on 30/11/2026, has no "time zone", "timezone" or
"UTC"; nor have the AR guidance pages on registration, notification submission and interface functions, "Last updated:
12 September 2026". The manual "V1.6", "December 2026", 61 pages, linked from the manual's page "Last updated: 15
December 2026 - version 1.6" and read 23/12/2026, carries the same two sentences.) So a date field (format `datetime`: v22, v26, v26a, i37, i38) is an instant written in RFC 3339
with its offset: `YYYY-MM-DDThh:mm:ss`, an optional fraction of seconds, then `Z` or `±hh:mm` (any offset up to
±23:59), an instant that exists, kept in the payload exactly as written. Anything else is refused: a value without an
offset, as under every earlier glossary (it would be read in a zone the tool does not know, and the legal clock would
move by hours), and the other forms Python's `datetime.fromisoformat` takes (no seconds, basic format, week dates,
`+hhmm`, lower-case `t` or `z`, white space around the value, an offset of 60 minutes), which change from one Python
version to the next: under `datetime` the answer is the same on every Python. Deadlines (`deadline_utc`) are
computed on the instant and written in UTC, as before: the 24 h, 72 h and 14-day counts do not depend on a zone. The
one calendar month of the incident final report (Art. 14(4)(c)) is counted on the UTC calendar from the recorded
submission; counted on the calendar of the reporter's zone it can end on another day (measured on every hour from 2026
through 2029 for the offsets +01:00, +02:00 and +03:00: 282 of 105 408 cases, up to 3 days later or 1 day earlier
than the UTC count). Typing the instant into the portal in the zone of one's settings
is the human's step of the submission. The field names (`awareness_datetime_utc`, `vulnerability_occurred_datetime_utc`,
`incident_datetime_utc`) are identifiers and stay as they are. The sbomify import keeps converting a non-UTC offset to
the same instant in UTC (listed as a normalisation): the instant is the same, and the converted form does not depend on
a setting. Under `enisa_srp_glossary_20261112` and the earlier glossaries the format stays `datetime-utc`, with the
reading those glossaries had, frozen with the notices recorded under them: an offset is required, and the forms outside
RFC 3339 are taken or refused as `datetime.fromisoformat` of the running Python does (a notice that uses one of them can
be verified on one Python version and refused on another; RFC 3339 values are read alike everywhere).

## Notice rules `srp-notice/2` (glossaries `enisa_srp_glossary_20261112`, `enisa_srp_glossary_20261130`, `enisa_srp_glossary_20261223`)

ENISA's FAQ (copy of 2026-11-12, sha256 dbe1d7d0…49cf8c): "The fields displayed and their requirements may differ depending on the notification
type and reporting stage." N/A is read as: the portal does not take the field at that stage, so a payload that
carries it does not describe what the portal will hold. The glossary of 21/10/2026 predates the platform upgrade of
04/11/2026, after which ENISA's SRP page says that "the documentation available on this site is currently being updated";
on 30/11/2026 the same page dates an upgrade "to version 1.4" to 17 November 2026 and carries the same sentence, three
days after the glossary of 27/11/2026; on 23/12/2026 it dates an upgrade "to version 1.6" to 15 December 2026, six days
before the glossary of 21/12/2026, with the same sentence:
the rules follow the published glossary, and the weekly drift check reports the next one. The rules, each a refusal with a reason (the notice is not
built, `cra notice` exits 1 and writes nothing):

1. **Unknown field.** A key of `fields` or of `previous_fields` that is not a field of the stream under the recorded
   glossary is refused. An old label (e.g. "End of support indicator") or a field of the other stream is unknown.
2. **Field not at this stage.** A field whose cell is N/A at this stage and that is present in `fields` is refused
   ("not a field of this stage under enisa_srp_glossary_20261223"). The fields entered at an earlier stage go in
   `previous_fields`, not in `fields`. N/A fields are never copied forward.
3. **Condition not met.** v22 (`corrective_available_date`) at the early warning or at 72 h without v17
   (`user_measures`) in `fields` or `previous_fields`; v29 (`pec_delay_reason`) or v30 (`further_information_cdac`) at 72 h
   without a non-empty v28 (`particular_exceptional_circumstances`) in `fields`: refused. Under
   `enisa_srp_glossary_20261223`, `suspected_malicious_description` (i31) in `fields` when `suspected_malicious` in
   `fields` (after the copy from the previous stage) is not "Yes" or "Unknown": refused.
4. **Not the manufacturer's field.** Row 41 "CSIRT Note" is "entered by the designated CSIRT": a notice built by the
   manufacturer's representative that carries `csirt_note` is refused. The field stays in the schema (rows map 1:1).
5. **Type.** text and datetime fields are JSON strings; `list` and `enum-list` fields are lists of strings; an `enum`
   value is one of its strings. Any other JSON type (number, boolean, object, a nested list) is refused. Lengths are
   counted on the string. `fields` and `previous_fields` are JSON objects; a duplicate key in the file given to
   `cra notice --fields/--previous` or `cra check-notice` is refused.
6. **Missing required.** A field coded R at this stage (or C, when it was R at an earlier stage) and absent is not a
   refusal: the notice is built and recorded with `"complete": false` and the field in `missing_required`, and
   `cra notice` exits 1. "Complete" is never declared by silence. This is the evidence that a draft existed, complete
   or not, before the deadline.
7. **Deadline.** The awareness instant (v26/i37) is a field of the early warning only. At 72 h the deadline is
   awareness + 72 h with the awareness taken from `previous_fields`; without it the deadline is `null`
   (undetermined, never invented). The final report deadline is unchanged (vulnerability: v22 + 14 days; incident:
   one calendar month from the submission of the 72 h notification, recorded in the vulnerability record).
8. **Binding to the vulnerability record.** The awareness instant and the CVE/EUVD ids used to bind a notice to the
   recorded vulnerability event are read from `fields`, else from `previous_fields`. A binding that is refused (an
   awareness instant different from the recorded one, without `--divergence-reason`) is refused before the drop file is
   written.

### Amendment of 13/11/2026 (cra-evidence 0.8.0): two stages without a glossary column; imported notices

Written before the code. No notice recorded before carries these stages or keys, so no recorded verdict changes.

9. **Stages `intermediate` and `users_informed`.** Article 14(6) (an intermediate report when the CSIRT designated as
   coordinator requests one) and 14(8) (the impacted users informed) name two more steps; the glossary has no column
   for them. A notice at these stages is judged by rules 1 (unknown field), 4 (`csirt_note`) and 5 (type) only: no
   field is "not at this stage", none is required, `complete` is `null` (not evaluated, never `true`),
   `missing_required` is `[]`, the deadline is `null`. Any field of the stream may be in `fields` or `previous_fields`.
   The invariant of every stage still applies: an awareness instant (v26/i37) later than the recording host's clock
   plus 5 minutes is refused.
10. **Imported notices** (`cra import sbomify`, below). The drop file is `"schema": "cra-srp/3"`: the keys of
   `cra-srp/2` plus `"source"` and `"filing"`.
   - `source`: `{"tool", "tool_version", "document_sha256", "absent_at_source", "later_stage", "readings", "normalisations"}` — the tool that recorded the notice
     (`"cra-evidence"` for a notice built here — the value is an identifier and stays as it is after the rename to
     omega-cra-evol in 0.10.0 — or `"sbomify"`), its version or commit, the sha256 of the exact source
     document (the export file, kept byte for byte), and the glossary rows the source does not carry (never filled in).
   - `filing`: `null`, or `{"declared_by", "srp_reference", "filed_at", "filed_by"}` exactly as the source recorded it —
     a declaration of that tool, not a proof of submission.
   - Every non-empty (field, value) pair of the source document ends up in exactly one place: a field of `fields`, of
     `previous_fields`, or the importer's list of unmapped pairs; an import with a non-empty unmapped list is refused
     and writes nothing. A value that does not convert is refused, never replaced by a default.
   - `notice_sha3` covers `source` and `filing` too.

### Importing from sbomify (`cra import sbomify`) — measured on its API at commit 4ef6128 (13/11/2026)

The source is the JSON of sbomify's API, kept byte for byte: `GET /api/v1/compliance/cra-reports/{id}` (the report:
`kind`, `aware_at`, `occurred_at`, `measure_available_at`, `values`, `filings`) and
`GET /api/v1/compliance/cra-reports/{id}/filings/{filing_id}` (one filing: `stage`, `srp_reference`, `filed_at`,
`filed_by`, and `snapshot` = the report's `srp_fields` and dates when the filing was recorded). Measured on real
responses (3 reports, 9 filings, all five stages; fixtures in `tests/fixtures/sbomify_4ef6128/`):
- sbomify's filing documents carry 39 of the glossary's rows: all except 1 (sbomify records the notification type as
  the report's `kind`, which becomes the notice's `stream`; it is not copied into the field, so that every field of an
  imported notice comes from a pair of its own filing document), 4 (system-generated in the portal), 7a (new in 1.6)
  and 41 (the CSIRT's). These are `absent_at_source`. Rows 1 and 4 are required at the early warning: an imported early
  warning is therefore recorded with `complete` false and both in `missing_required`.
- The snapshot is **cumulative**: every filing holds every value of the report, whatever the stage (sbomify's model,
  "copied from previous step", is the one of the glossaries before 1.6).
- Dates are RFC 3339 with an offset (`+00:00` measured); a date without a zone is refused by sbomify itself (HTTP 422).
  They are the snapshot's own keys (`aware_at`, `occurred_at`, `measure_available_at`): the same id inside
  `srp_fields` would be a second pair for one field, and is refused. A date whose UTC instant falls outside the years
  1-9999 is refused.

Mapping (sbomify id → field, row): title→`title` 2; summary→`summary` 3; member_states→`member_states_available` 5;
product_name→`product_name` 6; product_version→`product_version` 7; product_type→`product_type` 8; product_class→
`product_class` 9; product_category→`product_category` 10; end_of_support→`end_of_support` 11; component_name→
`component_name` 12; measure_expected→`mitigating_measure_expected_shortly` 13; user_action→`user_action_reduce_impact`
14; sensitivity→`sensitivity_justification` 15; measures_taken→`corrective_measures_taken` 16; measures_for_users→
`user_measures` 17; attack_vector→`attack_vector` 18; cve_id v19; euvd_id v20; general_information v21;
measure_available_at (date)→`corrective_available_date` v22; measure_details→`security_update_details` v23;
vulnerability_severity→`severity_description` v24; vulnerability_impact→`impact_description` v25; aware_at (date,
vulnerability)→`awareness_datetime_utc` v26; occurred_at (date, vulnerability)→`vulnerability_occurred_datetime_utc`
v26a; malicious_actor v27; pec→`particular_exceptional_circumstances` v28; pec_delay_reason v29;
further_information→`further_information_cdac` v30; suspected_unlawful→`suspected_malicious` i31; incident_nature i32;
incident_mitigation→`mitigation_measures` i33; incident_severity→`severity_description` i34; incident_impact→
`impact_description` i35; root_cause→`threat_type_root_cause` i36; aware_at (date, incident)→`awareness_datetime_utc`
i37; occurred_at (date, incident)→`incident_datetime_utc` i38; initial_assessment i39; ar_note 40.

Conversions — closed lists; any other value refuses the import with the field and the value:
- `product_type`: "Default"→"Default", "Important Product with Digital Elements"→"Important", "Critical Product with
  Digital Elements"→"Critical".
- `member_states`: split on commas, each part stripped, each an EU Member State code (the 27 ISO 3166-1 alpha-2 codes,
  "EL" accepted for Greece as in EU usage); empty parts refused; a Member State given twice ("AT, AT", or "GR, EL":
  two codes of Greece) refused, never de-duplicated.
- dates: an offset other than `Z`/`+00:00` is converted to the same instant in UTC (listed as a normalisation);
  no offset is refused.
- `pec`, `pec_delay_reason` (free text in sbomify, a set of three checkboxes in the glossary): the exact text of one
  of the three glossary options (`PEC_OPTIONS`) → its code; "" (or one of "None", "No", "Not applicable", "N/A",
  exactly) → **no option ticked**: the field is left out and the pair is listed under `readings` with that reading;
  anything else is refused (never guessed).

Where each non-empty pair of a filing's snapshot goes, for a filing at stage S (glossary of the instant `filed_at`):
1. a field the glossary admits at S → `fields`;
2. else a field the glossary admits at an earlier stage → `previous_fields` (sbomify's cumulative record carries the
   earlier stages' values);
3. else (a field the glossary admits only at a later stage, e.g. row 18 at the early warning) → `later_stage`, listed
   with the stage that admits it: recorded, not part of this stage's notice;
4. a `pec`/`pec_delay_reason` reading → `readings`.
At `intermediate` and `users_informed` every pair goes to `fields` (rule 9). `unmapped` must be empty; the drop file's
`source` carries `later_stage` and `readings`, so every pair of the source is accounted for, and the source document
itself is kept. Glossary by instant: a filing whose `filed_at` is before 2026-10-21T00:00:00Z (publication of the
glossary 1.6) is refused — the earlier glossaries are not mapped for import; from 2026-10-21T00:00:00Z it is judged
under `enisa_srp_glossary_20261112`, from 2026-11-27T00:00:00Z (the date of the page 1.7) under
`enisa_srp_glossary_20261130`, from 2026-12-21T00:00:00Z (the date of the page 1.8) under `enisa_srp_glossary_20261223`.
sbomify has no field for the description of i31: a filing of 1.8 whose `suspected_unlawful` is "Yes" is imported as an
incomplete notice (`suspected_malicious_description` missing), and one whose value is not exactly "Yes", "Unknown" or
"No" is refused. Whether the portal upgraded on 15/12/2026 took the choice of i31 before the glossary 1.8 is not known
here: a filing of 15-20/12/2026 is judged under 1.7. The boundary is the day printed on the page, read as 00:00 UTC (the page gives no hour).
ENISA's SRP page dates a platform upgrade to 17/11/2026, ten days earlier; whether the portal took "Already exists" from
that day is not known here, so a filing of 17-26/11/2026 that carries it is refused under 1.6, with the reason.

The vulnerability or incident event is recorded once per report before its notices (`awareness` = sbomify's `aware_at`,
a declaration of the manufacturer; ids from `cve_id`/`euvd_id`; source `sbomify`), so that rule 8 binds every notice.

## Rules `srp-notice/1` (glossaries `enisa_srp_glossary_20260915`, `enisa_srp_glossary_20260929`)

Frozen as they were in cra-evidence 0.6.0, so that a notice recorded then is judged now as it was judged then: unknown
field refused; N/A field present accepted; C fields copied from `previous_fields`; R/C missing reported; i31 an enum
Yes/No/Unknown; values of any JSON type accepted as before. Two rules are added to both versions because they cannot
change the verdict on a recorded notice (the drop files of 0.6.0 do not carry `previous_fields`, and a parsed file has
no duplicate keys left): an unknown key in `previous_fields` is refused, and so is a duplicate key in the files given to
`cra notice --fields/--previous`.

## Recording the version; reading old records

- Drop file (`cra notice --drop`): `"schema": "cra-srp/2"`, with `"glossary_version"` and `"previous_fields"` (the
  previous stage's payload as given, or `null`). `notice_sha3` covers `glossary_version` too.
- Ledger record `cra_srp_notice`: gains `"glossary_version"`. Records are digested as written (`record_sha3`), so the
  records written before keep verifying with every verifier; the external verifiers (JavaScript, Go, Rust, Java) check
  chain, digests, anchor, signature and tip, and do not read the notice fields or the glossary.
- Old drop files (`"schema": "cra-srp/1"`, no `glossary_version`): the version is read from the exact
  `glossary_source` string they carry — "ENISA CRA SRP Glossary (39 fields), read 2026-09-15" with or without the
  snapshot sentence → `enisa_srp_glossary_20260915`; "ENISA CRA SRP Glossary (40 fields; page dated 25 September 2026),
  read 2026-09-29 — …" → `enisa_srp_glossary_20260929`. Any other string is refused, not guessed. Their `notice_sha3`
  was computed without `glossary_version`, and over `previous_fields` when `--previous` was used; those files do not
  carry `previous_fields`, so for them the hash is recomputed only when it was built without `--previous`.
- A `cra-srp/2` file naming an `srp-notice/1` glossary is refused: `cra notice` builds a new notice under the newest
  glossary only (the older ones are read, never written).
- Old ledger records (no `glossary_version`): the version is the one of the drop file the record names
  (`drop.drop_file`) and binds (`drop.drop_sha3`).
- `cra check-notice DROP [--ledger LEDGER]` rebuilds the notice under the RECORDED version and its rules, and compares
  `complete`, `missing_required`, `deadline_utc` and `notice_sha3` with what the file says. With `--ledger` it also
  verifies the chain and finds the record by `notice_id`: the file's SHA3-256 must equal the record's `drop.drop_sha3`,
  and `stream`, `stage`, `complete`, `missing_required`, `notice_sha3` (and `glossary_version` when recorded) must
  agree. A legacy file built with `--previous` is verified through the ledger's `drop_sha3` only. Exit 0 = verified,
  1 = not verified (reasons listed), 2 = usage.

Deadlines: EW = awareness + 24 h; N = awareness + 72 h; FR (vulnerability) = 14 days after the corrective/mitigating
measure is available (undetermined until then, Art. 14(2)(c)); FR (incident) = one calendar month after the
submission of the incident notification (Art. 14(4)(c); undetermined until that submission is recorded).

PEC options (rows v28/v29, Art. 16(2) third subparagraph): `no_other_member_state` = actively exploited, and according to the information available in no other Member State than the one of the coordinating CSIRT; `contrary_to_essential_interests` = immediate further dissemination would likely supply information whose disclosure would be contrary to the essential interests of that Member State; `imminent_high_risk` = the notified vulnerability poses an imminent high cybersecurity risk stemming from the further dissemination.

<!-- tables: generated by scripts/gen_srp_fields.py from omega_cra_evol/srp_notice.py; tests/test_srp_glossary_16.py checks them -->

## Tables of `enisa_srp_glossary_20261223` (Version 1.8. Last update: 21 December 2026; rules srp-notice/2)

### Common fields (19)

| row | field | EW 24h | N 72h | FR | format |
|---|---|---|---|---|---|
| 1 | `notification_type` | R | - | - | enum ['Vulnerability', 'Incident'] |
| 2 | `title` | R | - | - | text (max 255) |
| 3 | `summary` | R | - | - | text (max 4000) |
| 4 | `manufacturer_name` | R | - | - | text (max 255) |
| 5 | `member_states_available` | R | - | - | list |
| 6 | `product_name` | R | - | - | text (max 255) |
| 7 | `product_version` | R | - | - | text (max 255) |
| 7a | `additional_information` | O | - | - | text (max 255) |
| 8 | `product_type` | O | - | - | enum ['Default', 'Important', 'Critical'] |
| 9 | `product_class` | O | - | - | enum ['Class I', 'Class II'] |
| 10 | `product_category` | O | - | - | text (max 255) |
| 11 | `end_of_support` | O | - | - | enum ['Yes', 'No'] |
| 12 | `component_name` | O | - | - | text (max 255) |
| 13 | `mitigating_measure_expected_shortly` | O | - | - | enum ['Yes', 'No', 'Already exists'] |
| 14 | `user_action_reduce_impact` | O | - | - | text (max 4000) |
| 15 | `sensitivity_justification` | O | O | - | text (max 255) |
| 16 | `corrective_measures_taken` | O | O | R | text (max 2000) |
| 17 | `user_measures` | O | O | R | text (max 4000) |
| 18 | `attack_vector` | - | O | - | text (max 255) |

### Actively exploited vulnerability (13)

| row | field | EW 24h | N 72h | FR | format |
|---|---|---|---|---|---|
| v19 | `cve_id` | O | - | - | text (max 255) |
| v20 | `euvd_id` | O | - | - | text (max 255) |
| v21 | `general_information` | O | R | - | text (max 4000) |
| v22 | `corrective_available_date` | O | O | R | datetime — early_warning: only with `user_measures`; notification: only with `user_measures` |
| v23 | `security_update_details` | O | O | R | text (max 2000) |
| v24 | `severity_description` | O | O | R | text (max 4000) |
| v25 | `impact_description` | O | O | R | text (max 4000) |
| v26 | `awareness_datetime_utc` | R | - | - | datetime |
| v26a | `vulnerability_occurred_datetime_utc` | O | C | - | datetime |
| v27 | `malicious_actor` | O | O | A | text (max 100) |
| v28 | `particular_exceptional_circumstances` | - | O | - | enum-list ['no_other_member_state', 'contrary_to_essential_interests', 'imminent_high_risk'] |
| v29 | `pec_delay_reason` | - | O | - | enum-list ['no_other_member_state', 'contrary_to_essential_interests', 'imminent_high_risk'] — notification: only with `particular_exceptional_circumstances` |
| v30 | `further_information_cdac` | - | O | - | text (max 800) — notification: only with `particular_exceptional_circumstances` |

### Severe incident (10)

| row | field | EW 24h | N 72h | FR | format |
|---|---|---|---|---|---|
| i31 | `suspected_malicious` | R | C | - | enum ['Yes', 'Unknown', 'No'] |
| i31 | `suspected_malicious_description` | R | C | - | text (no maximum in the glossary) — shown by `suspected_malicious`: required when Yes, optional when Unknown; refused with any other choice or none |
| i32 | `incident_nature` | O | R | - | text (max 4000) |
| i33 | `mitigation_measures` | O | O | R | text (max 4000) |
| i34 | `severity_description` | O | O | R | text (max 4000) |
| i35 | `impact_description` | O | O | R | text (max 4000) |
| i36 | `threat_type_root_cause` | O | O | R | text (max 255) |
| i37 | `awareness_datetime_utc` | R | - | - | datetime |
| i38 | `incident_datetime_utc` | O | O | - | datetime |
| i39 | `initial_assessment` | O | R | - | text (max 4000) |

### Common fields (2)

| row | field | EW 24h | N 72h | FR | format |
|---|---|---|---|---|---|
| 40 | `ar_note` | O | O | O | text (no maximum in the glossary) |
| 41 | `csirt_note` | O | O | O | text (no maximum in the glossary) — entered by the CSIRT: refused in a notice |

`enisa_srp_glossary_20261130` (Version 1.7. Last update: 27 November 2026; rules srp-notice/2) is `enisa_srp_glossary_20261223` with row i31 `suspected_malicious` text (max 255) and without `suspected_malicious_description`. `enisa_srp_glossary_20261112` (Version 1.6. Last update: 21 October 2026; rules srp-notice/2) is `enisa_srp_glossary_20261130` with row 13 `mitigating_measure_expected_shortly` enum ['Yes', 'No'] and the date fields (v22, v26, v26a, i37, i38) in format datetime-utc.

## Tables of `enisa_srp_glossary_20260929` (Version 1.3. Last update: 25 September 2026; rules srp-notice/1)

### Common fields (18)

| row | field | EW 24h | N 72h | FR | format |
|---|---|---|---|---|---|
| 1 | `notification_type` | R | C | C | enum ['Vulnerability', 'Incident'] |
| 2 | `title` | R | C | C | text (max 255) |
| 3 | `summary` | R | C | C | text (max 4000) |
| 4 | `manufacturer_name` | R | C | C | text (max 255) |
| 5 | `member_states_available` | R | C | C | list |
| 6 | `product_name` | R | C | C | text (max 255) |
| 7 | `product_version` | R | C | C | text (max 255) |
| 8 | `product_type` | O | C | C | enum ['Default', 'Important', 'Critical'] |
| 9 | `product_class` | O | C | C | enum ['Class I', 'Class II'] |
| 10 | `product_category` | O | C | C | text (max 255) |
| 11 | `end_of_support` | O | C | C | enum ['Yes', 'No'] |
| 12 | `component_name` | O | C | C | text (max 255) |
| 13 | `mitigating_measure_expected_shortly` | O | C | C | enum ['Yes', 'No'] |
| 14 | `user_action_reduce_impact` | O | C | C | text (max 4000) |
| 15 | `sensitivity_justification` | O | O | C | text (max 255) |
| 16 | `corrective_measures_taken` | O | O | R | text (max 2000) |
| 17 | `user_measures` | O | O | R | text (max 4000) |
| 18 | `attack_vector` | - | O | O | text (max 255) |

### Actively exploited vulnerability (13)

| row | field | EW 24h | N 72h | FR | format |
|---|---|---|---|---|---|
| v19 | `cve_id` | O | C | C | text (max 255) |
| v20 | `euvd_id` | O | C | C | text (max 255) |
| v21 | `general_information` | O | R | C | text (max 4000) |
| v22 | `corrective_available_date` | O | O | R | datetime-utc |
| v23 | `security_update_details` | O | O | R | text (max 2000) |
| v24 | `severity_description` | O | O | R | text (max 4000) |
| v25 | `impact_description` | O | O | R | text (max 4000) |
| v26 | `awareness_datetime_utc` | R | C | C | datetime-utc |
| v26a | `vulnerability_occurred_datetime_utc` | O | R | C | datetime-utc |
| v27 | `malicious_actor` | O | O | A | text (max 100) |
| v28 | `particular_exceptional_circumstances` | - | O | - | enum-list ['no_other_member_state', 'contrary_to_essential_interests', 'imminent_high_risk'] |
| v29 | `pec_delay_reason` | - | O | - | enum-list ['no_other_member_state', 'contrary_to_essential_interests', 'imminent_high_risk'] |
| v30 | `further_information_cdac` | O | O | C | text (max 800) |

### Severe incident (9)

| row | field | EW 24h | N 72h | FR | format |
|---|---|---|---|---|---|
| i31 | `suspected_malicious` | R | C | C | enum ['Yes', 'No', 'Unknown'] |
| i32 | `incident_nature` | O | R | C | text (max 4000) |
| i33 | `mitigation_measures` | O | O | R | text (max 4000) |
| i34 | `severity_description` | O | O | R | text (max 4000) |
| i35 | `impact_description` | O | O | R | text (max 4000) |
| i36 | `threat_type_root_cause` | O | O | R | text (max 255) |
| i37 | `awareness_datetime_utc` | R | R | C | datetime-utc |
| i38 | `incident_datetime_utc` | O | R | O | datetime-utc |
| i39 | `initial_assessment` | O | R | C | text (max 4000) |

`enisa_srp_glossary_20260915` is `enisa_srp_glossary_20260929` without row v26a (`vulnerability_occurred_datetime_utc`).

<!-- end of tables -->
