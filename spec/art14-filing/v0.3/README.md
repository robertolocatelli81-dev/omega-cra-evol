# Predicate type `art14-filing` v0.3 — v0.2 plus the submission and its evidence

TypeURI: `https://github.com/robertolocatelli81-dev/omega-cra-evol/tree/master/spec/art14-filing/v0.3`

Status: draft, written before the code (29/12/2026). Normative for omega-cra-evol from 0.18.0. A delta over
[`v0.2`](../v0.2/README.md): every rule of v0.1 and v0.2 applies unchanged, except where §2–§4 below say otherwise. (The
TypeURI has the present name of the repository; those of v0.1 and v0.2 are frozen under the earlier one.)

## 1. What it adds, and what it does not prove

- `submission` — the record of the submission on ENISA's portal (spec/SRP_SUBMISSION.md), signed: Notification ID, instant, CSIRT and why,
  role, the deadline of the law and the counter of the portal, and the ledger entry that holds the whole record;
- `submissionEvidence` — fingerprints of what the operator kept of the submission (a screenshot, the confirmation e-mail, a PDF),
  each with an RFC 3161 time-stamp token.

**The evidence does not prove that ENISA or a CSIRT received anything.** It proves that a file with that fingerprint existed when the
time-stamping authority signed it, and that the signer ties it to this submission. What the file shows, and
whether it is genuine, is for whoever reads it.

**The file never enters the ledger, the pack or the statement: only its fingerprints do.** A screenshot of the portal or an e-mail carries
the name and address of a person and, before disclosure, details of a vulnerability. Keep the file where such documents are kept, and
show it to whom it concerns. A fingerprint does not let anyone read the file; it does let whoever has the file recognise it.

## 2. Predicate

The v0.2 predicate with one more mandatory key, `submission`, and one optional, `submissionEvidence`. Closed at every level, as before.

```jsonc
{
  // … every key of v0.1 §4 and v0.2 §2 …
  "submission": {
    "entryIndex": 7, "entryHash": "<64 hex>",            // the `submitted` record in the ledger
    "notificationId": "…",                               // v0.2 §2.2 form
    "submittedAt": "2026-12-01T10:00:00Z",
    "reporterRole": "manufacturer",                      // or open_source_steward
    "csirt": "IT", "csirtBasis": "main_establishment_decisions",   // SRP_SUBMISSION.md §3
    "platformVersion": "1.6",                            // or null
    "legalDeadlineAt": "2026-12-02T08:00:00Z",           // legal.deadline_utc of the record, or null
    "portalCounterAt": "2026-12-03T10:00:00Z"            // what the portal counts for the NEXT stage (shown, else computed), or null
  },
  "submissionEvidence": [                                // optional; 1 to 16 entries
    {"kind": "screenshot", "sha256": "<64 hex>", "sha3_256": "<64 hex>", "rfc3161": "<base64>"}
  ]
}
```

| rule | refused with |
|---|---|
| types, unknown and missing keys, enumerations, instants, as in v0.1 §4.1 | `predicate_type_error`, `predicate_unknown_key`, `predicate_missing_key`, `predicate_enum`, `predicate_timestamp` |
| `notificationId`: 1 to 255 characters, as `caseReference` (v0.2 §2.2) | `predicate_identifier` |
| `filing` is null when `source.tool` is `cra-evidence`: `submission` says it (one place for one fact). For an imported notice `filing` stays what its source recorded | `predicate_rule` |
| `legalDeadlineAt` equals `deadlineAt` (to the second) at `early_warning` and `notification` | `deadline` |
| `submittedAt` is not before `awareAt`, `attestedAt` not before `submittedAt` | `rule4` |
| the evidence list is not empty (none: omit the key), at most 16, no `sha256` twice | `predicate_rule` |
| `kind` is `screenshot`, `email` or `pdf` | `predicate_enum` |
| `rfc3161`: standard base64 with padding, at most 65536 characters, of a TimeStampResp or TimeStampToken whose imprint is SHA-256 over the file, i.e. equals `sha256` | `evidence_token` |
| the token's genTime is not more than 5 minutes before `submittedAt`, nor after `attestedAt` | `evidence_time` |

The envelope: `payload` and `sig` are in either alphabet of DSSE, **with their padding** (RFC 4648 §3.2) and with zero unused bits (§3.5), else `base64`: one
alphabet, one spelling. (v0.1 and v0.2 keep reading a value without padding.)

## 3. Checks against the ledger and the files

**Rule 6** (with `--ledger`): the entry at `entryIndex` has self hash `entryHash`, is a `submitted` record that passes spec/SRP_SUBMISSION.md
§5, is about this subject (`notice.drop_sha3` = the subject's sha3_256, `notice.entry_idx` = `ledger.entryIndex`) and product, and says what `submission` says.
Otherwise: `rule6`. The receipt also shows the last status the ledger records for the Notification ID (`status_in_ledger`): a submission later
marked `invalid` stays a true statement about what was submitted, and the reader is told.

**Rule 7** (with `--evidence FILE`, repeatable): the sha256 and sha3_256 of each file given are those of one entry. Otherwise `evidence_mismatch`.
Entries whose file is not given are `not compared`.

**Rule 8** (with `--tsa-cert PEM`, repeatable): each token is verified as spec/TIME_ANCHOR.md §5 does (its signature, and a TSA that ends
at a pinned certificate). Otherwise `evidence_timestamp`. **Without it the time is `not verified`**: the token is read and its
imprint and genTime compared, its signature is not, and the receipt says so. A host with no usable openssl gives `not_checkable`.

`--evidence` or `--tsa-cert` with a statement that carries no evidence is `evidence_absent`: what was asked cannot be answered, and is not passed over.

## 4. Producing

`cra attest DROP --ledger L --submission NOTIFICATION_ID [--evidence KIND FILE TOKEN]… …` writes v0.3; without `--submission` nothing changes
(v0.2). The token is asked for by the operator, before: `openssl ts -query -data FILE -sha256 -cert -out FILE.tsq`, sent to a time-stamping authority: only the
fingerprint leaves the machine. `cra attest` itself contacts nobody. It refuses a file whose first bytes are not of its kind
(screenshot: PNG, JPEG or WebP; pdf: `%PDF-`; email: a header line, or an Outlook `.msg`), so that a wrong file is noticed on the day.

## 5. Receipt

For a v0.3 statement that is accepted, beside the keys of v0.2 §5:

- `submission`: `{declared, ledger, status_in_ledger}`, `ledger` being `PASS`, `FAIL` or `not_evaluated`;
- `submission_evidence`: for each entry `{kind, sha256, time, time_result, file_result}`: `time_result` is `verified`, `FAIL` or `not verified (give --tsa-cert)`, `file_result`
  `matched` or `not compared`.

## 6. Change log

- v0.3 (29/12/2026): first draft.
