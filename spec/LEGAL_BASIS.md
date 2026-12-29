# Legal basis — as read from primary sources on 15/09/2026, re-checked on 20/09/2026, 29/09/2026, 19/10/2026, 12/11/2026, 17/11/2026, 18/11/2026, 30/11/2026, 23/12/2026 and 29/12/2026

Regulation (EU) 2024/2847 (Cyber Resilience Act). Sources consulted on 15/09/2026:
- European Commission, "Cyber Resilience Act — Reporting obligations": https://digital-strategy.ec.europa.eu/en/policies/cra-reporting
- ENISA, Single Reporting Platform: https://www.enisa.europa.eu/topics/product-security/single-reporting-platform-srp
  (portal https://portal.cra-srp.enisa.europa.eu/, "operational as of 11 September 2026"), CRA SRP Glossary (39 fields on
  15/09/2026; the vendored table had 44 rows — 3 section headers, 2 unnumbered continuation rows, 39 numbered fields — dated
  snapshot in `spec/sources/enisa_srp_glossary_20260915.json`, kept for history; the reference since 29/09/2026 is
  `spec/sources/enisa_srp_glossary_20260929.json`, 45 rows, 40 numbered fields — see the re-check below), AR User Manual, PEC guidance.
- EUR-Lex, Regulation (EU) 2024/2847, OJ L 2024/2847: https://eur-lex.europa.eu/eli/reg/2024/2847/oj (Art. 13(13), 14, 16, 24, 71 re-read).
- CycloneDX specification overview (1.7 current, ECMA-424): https://cyclonedx.org/specification/overview/; JSON schemas 1.6 and 1.7 vendored in `spec/schemas/` (Apache-2.0, OWASP CycloneDX).
- ENISA, "The CRA Single Reporting Platform is launched" (news, September 2026).

Re-check of 20/09/2026 (what changed: nothing in the obligations):
- ENISA SRP FAQ (https://www.enisa.europa.eu/topics/product-security/single-reporting-platform-srp/frequently-asked-questions):
  "no Application Programming Interface (API) will be provided at the initial release of the SRP, so notifications must
  be submitted through the platform interface. API functionality may be considered in a future phase of the SRP";
  voluntary notifications (Art. 15) "in a future phase".
- CRA SRP Glossary re-downloaded and diffed against the vendored snapshot of 15/09/2026: same header, same 44 rows (39 fields), 0
  differences (`spec/sources/enisa_srp_glossary_20260915.json` stays the reference).
- Digital Omnibus (Commission proposal of 19/11/2025, procedure 2025/0360(COD), summary on the Parliament's Legislative
  Observatory): a single entry point for cyber incident reporting ("report once, share many") to be built by ENISA on
  the CRA reporting platform; a PROPOSAL, not adopted — the Art. 14 deadlines and the SRP as the channel are unchanged.
- The Commission's cybersecurity package of 20/01/2026 (Cybersecurity Act revision, NIS2 amendments) does not amend
  Regulation (EU) 2024/2847.

Re-check of 29/09/2026 (what changed: one glossary field; nothing in the obligations):
- CRA SRP Glossary, page "Version 1.3. Last update: 25 September 2026", extracted from the raw HTML with the same method as
  the 15/09/2026 snapshot (the method reproduces the 15/09/2026 file byte-exact) and diffed row by row: header identical; the
  44 rows of 15/09/2026 all present, unchanged and in the same order; one row inserted between v26 and v27 — **v26a, "Date and
  time when the Actively Exploited Vulnerability occurred (UTC time)"** (AEV; Optional at the early warning, Required at the
  72 h notification, copied forward at the final report). New snapshot `spec/sources/enisa_srp_glossary_20260929.json` (45
  rows, 40 numbered fields: 18 common, 13 AEV, 9 SI); schema field `vulnerability_occurred_datetime_utc`. The page's footnotes
  outside the table ([1] on v26: "This field will be available in the next release of the Platform"; [2] on i37: "In the
  current release this field is named: Date and time when the incident was detected (UTC time)") are not part of either
  snapshot; whether they changed between 15/09 and 25/09 is not measured. The Art. 14 deadlines are unchanged.

Re-check of 17/10/2026 by Athena, the project's confined research agent (EUR-Lex served no text to her fetcher; she read
a secondary reproduction), reviewed by Noûs on 19/10/2026 against the primary texts below. What changed: no obligation;
the provisions are newly used by `omega_cra_evol/applicability.py`, `cra obligations` and `VulnerabilityRecord.overdue()`.
- Regulation (EU) 2024/2847, OJ L, 2024/2847, 20.11.2024, Official Journal XHTML from the Publications Office
  (http://publications.europa.eu/resource/celex/32024R2847 → cellar 21b7d4eb-a6e2-11ef-85f0-01aa75ed71a1.0006.03, sha256
  fe0cca4a0caec50e7cf5a91432b94a19b211f86be8584fdba56372bdcea571ed, downloaded 19/10/2026):
  - Art. 71(2): applies from 11 December 2027; "However, Article 14 shall apply from 11 September 2026 and Chapter IV
    (Articles 35 to 51) shall apply from 11 June 2026."
  - Art. 69(2): products placed on the market before 11 December 2027 are subject to the requirements "only if, from that
    date, those products are subject to a substantial modification"; Art. 69(3): by derogation, Article 14 applies to all
    products in scope placed on the market before 11 December 2027.
  - Art. 24(3): Art. 14(1) applies to open-source software stewards "to the extent that they are involved in the
    development of the products with digital elements"; Art. 14(3) **and (8)** "to the extent that severe incidents ... affect network and
    information systems provided by the open-source software stewards for the development of such products". (The
    17/10 draft named 14(3) only: corrected.) Art. 24 applies from 11 December 2027 (Art. 71(2)).
  - Art. 13(8) third subparagraph ("at least five years"; for a shorter expected use, "the expected use time"), 13(9)
    ("a minimum of 10 years or for the remainder of the support period, whichever is longer"), 13(13) ("at least 10
    years after the product ... has been placed on the market or for the support period, whichever is longer").
  - Art. 14(1) and (3): the manufacturer notifies what "it becomes aware of"; Art. 14(8): inform the impacted users, no
    hour count.
- Regulation (EEC, Euratom) No 1182/71 (http://publications.europa.eu/resource/celex/31971R1182, sha256
  d04e07610a25c0dad545733afff515b670eb5a428480c71a6cd7a3a4732c74a5): Art. 4(2), application fixed at a given date occurs "at
  the beginning of the first hour of the day falling on that date"; Art. 3(1) second subparagraph and 3(2)(c), a period in
  years from an event excludes the day of the event and ends "with the expiry of the last hour" of the same date in the
  last year (the month's last day when that date does not exist). No time zone is named. 1182/71 speaks of acts of the
  Council or the Commission; applying it to this Regulation is this tool's reading. Art. 3(4) (a last day on a Saturday,
  Sunday or public holiday) is not applied.
- Commission guidance C(2026) 5252 (27/07/2026), annex, document 131456 (sha256 fe209c25…8234), §217, pp. 75–76 (the
  covering note approves the content of the DRAFT guidance and says it will be formally adopted, and apply, once all
  language versions are available; its formal adoption was not checked on 19/10/2026) —
  NON-BINDING: the obligation applies when the manufacturer "becomes aware of active exploitation"; a vulnerability "of
  whose active exploitation it had already become aware before 11 September 2026" is not reported (no retroactive
  reporting); a vulnerability known before that date whose active exploitation becomes known after it is reported. The
  84 pages name no time zone, midnight or start hour (searched 18/10/2026). §216: a steward's obligation likewise applies
  "upon becoming aware of an actively exploited vulnerability".
- Rule applied (Roberto, 18/10/2026): the trigger is the awareness of the ACTIVE EXPLOITATION (or of the severe incident),
  separate from the awareness of the vulnerability; every date threshold is computed at 00:00 UTC and at 00:00
  Europe/Brussels (11/09/2026: 2026-09-10T22:00:00Z, CEST; 11/12/2027: 2027-12-10T23:00:00Z, CET — checked against the
  IANA zone day by day 2000–2040 in the tests); when the two readings disagree the result is
  `depends_on_time_zone_reading` with both answers, never one picked in silence. The year horizons (13(8), 13(9), 13(13))
  are given under both readings, with the later one as `latest_until_utc`. Two readings only: the local midnight of the
  Member States at UTC+3 in September (Bulgaria, Cyprus, Estonia, Finland, Greece, Latvia, Lithuania, Romania:
  2026-09-10T21:00:00Z) and of the outermost regions (UTC−4 to UTC+4: from 2026-09-10T20:00:00Z to 2026-09-11T04:00:00Z)
  are not computed; a net answer is net between these two readings only. The 24 h / 72 h / 14-day / one-month counts
  of Art. 14 run from the instant itself (1182/71 Art. 3(1)-(2), which would leave out the hour or the day of the
  event, is NOT applied to them: their ends are up to one hour, or one day, earlier than under it).
- Not re-read on 19/10/2026: the ENISA SRP FAQ ("Updated: 15 October 2026" per Athena: steward reporting from 11/12/2027,
  no API at the initial release, voluntary notifications not implemented) and the EN 40000 standardisation status
  (secondary trackers only).

Re-check of 12/11/2026 (what changed: the glossary, three new rows and the stage cells; nothing in the obligations):
- CRA SRP Glossary page "Version 1.6. Last update: 21 October 2026", fetched 2026-11-12T20:06:53Z (HTTP 200, 66 023 bytes,
  sha256 fb24151b894277d03cc3c745b6d5c29c57de72cbfc7e9b1b356f6af4bc2fbc33), extracted with `scripts/srp_glossary.py`
  (positive control: on the raw page of 29/09/2026 it reproduces `spec/sources/enisa_srp_glossary_20260929.json` byte for
  byte). New snapshot `spec/sources/enisa_srp_glossary_20261112.json`: 49 rows, 43 numbered fields; rows 7a, 40, 41 added;
  the 72 h and final-report cells of most fields pass to N/A; i38 is Optional at 72 h. Field by field in
  `spec/SRP_FIELDS.md`. A page of 01/10/2026 ("Version 1.4", saved 10/10/2026, sha256
  c50437b206ae17f801ea7db49a23df954f81c455c4bbd571635d3f48c35efd98) already had rows 40 and 41: snapshot
  `spec/sources/enisa_srp_glossary_20261010.json`, kept for history.
- ENISA SRP page (read 2026-11-12): "On 4 November 2026, the CRA SRP was upgraded to version 1.3. The documentation … is
  currently being updated". The platform version and the glossary version are numbered separately.
- ENISA SRP FAQ (copy fetched 2026-11-12T19:54:02Z, sha256 dbe1d7d019c46ef85c89ec292018929b5a8a5eeb6055d6a3d38b60284049cf8c;
  two later fetches the same evening answered HTTP 429): "The fields displayed and their requirements may differ depending on the notification
  type and reporting stage"; still no API at the initial release. The Art. 14 deadlines are unchanged.

Re-check of 17/11/2026 (what changed: three corrigenda and three Commission acts read; NIST IR 8547 is final; nothing in
the Art. 14 deadlines). Texts of the Official Journal from the Publications Office
(`http://publications.europa.eu/resource/celex/<CELEX>`, English XHTML, fetched 2026-11-17 09:43–09:47 UTC; sha256 of
each file, first 16 hex digits); entry into force from the CELLAR SPARQL field `resource_legal_date_entry-into-force`.
CELLAR lists, for English titles containing "2024/2847": the Regulation, its corrigenda R(01), R(02) and R(04), and the
Commission acts 2025/1535, 2025/2392 and 2026/881 (a search by title: an act that does not name the Regulation in its
title is not found this way). Corrigendum R(03) (OJ L 2025/90768, 3.10.2025) has no English version; the French one,
read on 17/11/2026, corrects a word of Annex I, Part I, point (2)(c) ("à ce leurs" → "à ce que leurs"; no German,
Italian, Spanish or Polish version either). No effect on this tool.
- Regulation (EU) 2024/2847, same file as on 19/10/2026 (sha256 `fe0cca4a0caec50e…`): Art. 14 re-read whole; Art. 64(2),
  64(10) and 67 read for the corrigenda below.
- **Corrigendum R(01)**, OJ L 2024/90780, 5.12.2024 (`c1bbbc0e2734c7f3…`): the title reads "(EU) 2019/1020" for "(EU)
  No 2019/1020". No effect on this tool.
- **Corrigendum R(02)**, OJ L 2025/90555, 2.7.2025, ELI http://data.europa.eu/eli/reg/2024/2847/corrigendum/2025-07-02/oj
  (`8fb5f7dad72e6d92…`): Art. 64(10) reads "By way of derogation from paragraphs **2** to 9" for "3 to 9". Art. 64(2) is
  the paragraph that fines non-compliance with Articles 13 and 14, so the derogation now reaches Art. 14: the
  administrative fines "shall not apply to … manufacturers that qualify as microenterprises or small enterprises with
  regard to any failure to meet the deadline referred to in Article 14(2), point (a), or Article 14(4), point (a)" (the
  24 h early warnings). The obligation and its deadline stay; the 72 h notifications and the final reports are not in
  the derogation. This tool computes every deadline the same way for every manufacturer and does not determine the size
  of an enterprise: it never says a deadline does not apply.
- **Corrigendum R(04)**, OJ L 2025/90828, 17.10.2025, ELI http://data.europa.eu/eli/reg/2024/2847/corrigendum/2025-10-17/oj
  (`56458cbf1c09f57a…`): in Art. 67 the point added to Annex I of Directive (EU) 2020/1828 is numbered 72, not 69. No
  effect on this tool.
- **Commission Implementing Regulation (EU) 2025/2392** of 28 November 2025 on the technical description of the
  categories of important and critical products with digital elements, OJ L 1.12.2025 (`8dd48c7990527289…`), in force
  from 21 December 2025: the technical descriptions of the categories of Annex III (classes I and II) and Annex IV. This
  tool records the class a manufacturer declares (SRP glossary row 9, `product_class`, Class I or Class II; the sbomify
  product type Default, Important or Critical); it does not classify a product against these descriptions.
- **Commission Delegated Regulation (EU) 2026/881** of 11 December 2025 (Art. 14(9)), OJ L 20.4.2026
  (`87e373481fb6df59…`), in force from 10 May 2026: when the CSIRT that first receives a notification may delay its
  dissemination to the other CSIRTs (Arts. 3–5). It addresses the CSIRTs, not the manufacturer's deadlines. Art. 3(a) and
  recital 2 concern what the manufacturer indicates: that an effective mitigation is expected within 72 hours (glossary
  row 13, `mitigating_measure_expected_shortly`) and the Art. 16(2) third-subparagraph circumstances (rows v28/v29,
  `particular_exceptional_circumstances`, `pec_delay_reason`), which restrict ENISA's access only for the 72 h
  vulnerability notification. Those fields exist in this tool unchanged; the CSIRT's decision to delay is not recorded.
- **Commission Delegated Regulation (EU) 2025/1535** of 29 July 2025, OJ L 29.10.2025 (`28c824d7b817a83a…`), in force from
  18 November 2025: the Regulation does not apply to products with digital elements within Regulation (EU) No 168/2013
  (two- or three-wheel vehicles and quadricycles), except L1e vehicles designed to pedal. This tool does not decide scope.
- No implementing act under Art. 14(10) (format and procedures of the notifications) was found: the field vocabulary
  followed is ENISA's SRP glossary (above), not an implementing act.
- Digital Omnibus 2025/0360(COD), OEIL page fetched 2026-11-17T09:47Z (`87f97cc0277e13f5…`): "Awaiting committee
  decision"; still a proposal, and Regulation (EU) 2024/2847 is not among the acts the page names.
- **NIST IR 8547, *Transition to Post-Quantum Cryptography Standards*, final, October 2026** (CSRC document history:
  "11/12/24: IR 8547 (Draft)", "10/27/26: IR 8547 (Final)"; https://doi.org/10.6028/NIST.IR.8547, PDF sha256
  `3049cdfdd7c20417…`, fetched 2026-11-17): §4.1.1 Table 2, EdDSA with at least 128 bits of classical security strength
  (Ed25519 included), ECDSA and RSA: "Deprecated after 2030", "Disallowed after 2035". The same section says that SP
  800-57 had projected disallowing 112-bit public-key schemes "on January 1, 2031" and that NIST "will instead deprecate
  … after 2030": "after 2030" is from 1 January 2031, and "after 2035" from 1 January 2036. From 0.13.0 the default
  policy of `LongTermEvidence.verify` (`AlgorithmPolicy.nist_ir_8547()`) treats Ed25519 as broken from
  2036-01-01T00:00:00Z (`NIST_IR_8547_DISALLOWED_AFTER`; `NIST_IR_8547_DEPRECATED_AFTER` is 2031-01-01T00:00:00Z). From
  0.1.0 to 0.12.0 they were 2035-01-01 and 2030-01-01, one year earlier than the text; a caller passes its own
  `AlgorithmPolicy` for another date.

Re-check of 18/11/2026 (what changed: the Commission guidance is in the Official Journal; one amending act read;
nothing in the Art. 14 deadlines). Sources: the Publications Office (`http://publications.europa.eu/resource/…`,
English XHTML, fetched 2026-11-18 18:23–18:24 UTC) and its SPARQL endpoint for the works linked to
`celex/32024R2847`.
- **Acts linked to Regulation (EU) 2024/2847 in CELLAR**: one act that amends it (`resource_legal_amends_resource_legal`),
  **Regulation (EU) 2025/327** (European Health Data Space, OJ L 5.3.2025; file sha256 `bf331ac48264118f…`); one
  consolidated version, `02024R2847-20241120`; one Commission proposal recorded as proposing to amend it
  (`52026PC0590`: a proposal, not read here, not law). Regulation (EU) 2025/327, **Article 104**, "Amendment to
  Regulation (EU) 2024/2847": Art. 13(4) is replaced (the cybersecurity risk assessment goes into the technical
  documentation; for products "as referred to in Article 12 and Article 32(5a)" it may be part of the risk assessment
  other Union acts require), Art. 31(3) is replaced (a single set of technical documentation for those products) and
  Art. 32(5a) is inserted (EHR systems). No paragraph of Art. 14 is touched. This tool does not assess risk nor draw up
  the technical documentation: no effect on what it computes. (The date from which Article 104 applies was not read.)
- **Commission guidance on the application of Regulation (EU) 2024/2847, C/2026/6013, OJ C, 17.11.2026**
  (`http://publications.europa.eu/resource/oj/C_202606013`, sha256
  `06a9de5d027f614610ab6716772df90696228b5e23c7ee76676d26cf348eb502`): the guidance this file cited until now as the
  draft C(2026) 5252 (annex, §217) is published. §8: "This guidance is not binding for economic operators or other
  actors subject to the CRA. An authoritative interpretation of the CRA may only be given by the Court of Justice of the
  European Union." Paragraphs read:
  - §210: the Art. 14 obligation applies from 11 September 2026 to all products in scope, those placed on the market
    before 11 December 2027 included, and "the reporting obligations continue to apply after a product with digital
    elements is no longer supported".
  - §213: the manufacturer is "regarded as having become aware when, after such an initial assessment, it has a
    reasonable degree of certainty" that a vulnerability contained in its product is being actively exploited (or that a
    severe incident has occurred). This tool records the awareness instant the manufacturer declares; it does not
    assess it.
  - §217: same words as the draft — no reporting of vulnerabilities "of whose active exploitation it had already become
    aware before 11 September 2026"; a vulnerability known before that date whose active exploitation becomes known
    after it is reported. `art14_obligation()` is unchanged, and so is the text it writes into every vulnerability
    record (`interpretation`, which cites the draft C(2026) 5252: changing it would change the bytes of the records the
    art14-filing vectors are generated from); `cra obligations` prints `guidance_published` next to it
    (`applicability.GUIDANCE_PUBLISHED`).
  - §218: "a manufacturer is only required to report actively exploited vulnerabilities contained in their product with
    digital elements"; a vulnerability of a third-party component that cannot be exploited, or has not been exploited,
    in the product "is not subject to mandatory reporting for that manufacturer". From 0.13.0 a vulnerability record
    can name the component of the recorded SBOM (`cra vuln --component`, `spec/RECORD_LINKS.md`); whether the
    vulnerability is exploitable or exploited in the product stays the manufacturer's statement.
  - §233: a vulnerability is "known when it is listed in relevant publicly accessible vulnerability databases, such as
    the European vulnerability database … or other prominent vulnerability databases" (`cra feeds` reads CISA KEV and
    the ENISA EUVD exploited list for the exploitation signal; it does not decide "known").
- No implementing act on the format of the SBOM (Art. 13(24)) is among the acts CELLAR links to the Regulation. BSI
  TR-03183-2 v2.1.0 (2025-08-20), a German technical guideline, is not such an act; `cra sbom` reports its format
  minimum (CycloneDX 1.6, SPDX 3.0.1) as a notice (`spec/SBOM_INGEST.md`).
- Not re-read on 18/11/2026: the ENISA SRP glossary and FAQ (last read 12/11/2026).

Article 14, paragraph by paragraph, and what this tool supports (17/11/2026):

| Art. 14 | Supported | Not supported |
|---|---|---|
| (1), (3): notify an actively exploited vulnerability / a severe incident through the single reporting platform | when the obligation arises (`art14_obligation`, from 11/09/2026, both time-zone readings); the payload of each stage in the glossary vocabulary (`SRPNotice`) | submission (the SRP has no API; nothing is sent); whether a vulnerability is actively exploited or an incident severe (14(5)) is the manufacturer's determination |
| (2)(a), (4)(a): early warning within 24 h, Member States where the product is available; for an incident, whether unlawful or malicious acts are suspected | the 24 h deadline from the recorded awareness; fields 5 (`member_states_available`) and i31 (`suspected_malicious`), required at that stage | the micro/small-enterprise derogation from the fines (Art. 64(10) as corrected): not determined |
| (2)(b), (4)(b): notification within 72 h, with how sensitive the manufacturer considers the information | the 72 h deadline; field 15 (`sensitivity_justification`), rows v28/v29 | — |
| (2)(c): final report no later than 14 days after a corrective or mitigating measure is available; (4)(c): within one month after the incident notification | the deadline from the recorded instants (undetermined until they are recorded) | — |
| (6): intermediate report when the CSIRT asks | stage `intermediate`, recorded and attested | no deadline (the Regulation gives none); completeness not evaluated |
| (7): which CSIRT (main establishment, then the order (a)–(d)) | — | the coordinating CSIRT is not determined by this tool (field 5 lists the Member States where the product is available, not which CSIRT coordinates) |
| (8): inform the impacted users, where appropriate in a structured, machine-readable format | the instant (`user_information`, stage `users_informed`); a CSAF 2.0, OpenVEX or CycloneDX VEX document can be kept as an attachment of the locker | no deadline (the Regulation gives none); no advisory is written by this tool |
| (9), (10): delegated act on delaying dissemination (2026/881); implementing acts on format and procedures | 2026/881: see above | no Art. 14(10) implementing act found to follow (CELLAR, search by title, 17/11/2026) |

| Obligation | What this tool does | Reference |
|---|---|---|
| Actively exploited vulnerabilities: early warning within 24 h of awareness, notification within 72 h, final report no later than 14 days after a corrective or mitigating measure is available (Art. 14(2)(a)-(c)); severe incidents: 24 h, 72 h, final report "within one month after the submission of the incident notification" (Art. 14(4)(a)-(c)); reporting once through the Single Reporting Platform to the CSIRT designated as coordinator and ENISA | `VulnerabilityRecord.deadlines()/overdue()` with the clock anchored exactly as above (the incident final report is anchored to the recorded submission instant, calendar month; undetermined until recorded); `SRPNotice` builds the payload per stage in the glossary vocabulary and lists what is still missing; nothing is submitted (human portal) | Art. 14, Art. 16; applying from 11 September 2026 (Art. 71) — text re-read on EUR-Lex (OJ L, 2024/2847) on 15/09/2026 |
| Software bill of materials in a commonly used, machine-readable format covering at least the top-level dependencies, in the technical documentation | `SBOMRecord` (CycloneDX 1.6/1.7 subset; the generator's document is stored byte-exact since 0.3.0), from the installed environment (floor) or by ingesting a full generator's CycloneDX or SPDX document (stored byte-exact); an empty SBOM is recorded as not meeting the floor | Annex I Part II(1); full application 11 December 2027 |
| Technical documentation and EU declaration of conformity kept at the disposal of the market surveillance authorities for at least 10 years after the product is placed on the market or for the support period, whichever is longer | evidence pack (records the support period end when given, so the retention horizon is the right one) + hash-chained ledger + crypto-agile long-term seal, renewable before an algorithm is retired (NIST IR 8547, final, October 2026, https://doi.org/10.6028/NIST.IR.8547, §4.1.1 Table 2: quantum-vulnerable signatures deprecated after 2030, disallowed after 2035 — the verifier's default policy treats Ed25519 as broken from 2036-01-01, see the re-check of 17/11/2026) | Art. 13(13) (retention), Art. 31 (technical documentation content) |
| Art. 14 applies from 11 September 2026; the obligation arises on awareness of ACTIVE EXPLOITATION (not of the vulnerability) | `art14_obligation()` / `cra obligations --exploitation-aware [--vulnerability-aware]` / `VulnerabilityRecord.overdue()["art14_obligation"]`: obligation, no obligation, or depends on the time-zone reading (both answers) | Art. 14(1)/(3), Art. 71(2); Commission guidance C/2026/6013 (OJ C, 17.11.2026) §217 (non-binding; the draft was C(2026) 5252); Reg. 1182/71 Art. 4(2) |
| Open-source software stewards: reporting obligations from 11 December 2027 (Art. 14(1); 14(3) and (8) for severe incidents) | same tooling; the stream/stage model is identical, but `cra vuln` computes the manufacturer's start (11/09/2026): for a steward, before 11/12/2027 its `overdue` flags do not apply; `reporting_in_force("open_source_steward", …)` / `cra obligations --role open_source_steward` says from when, under both readings, with the Art. 24(3) scope condition recorded and never checked | Art. 24(3), Art. 71(2) |
| Products placed on the market before 11 December 2027: Art. 14 applies to them; the requirements only after a substantial modification from that date | `legacy_product_scope()` / `cra obligations --placed-on-market [--substantially-modified]`; scope (Art. 2) and "substantial" are not decided | Art. 69(2)-(3) |
| Support period at least five years (shorter only for a shorter expected use); each security update available 10 years or the remainder of the support period | `support_period()` (`meets_minimum` / `shorter_declared` / `below_minimum` / `depends_on_time_zone_reading`; `cra obligations` exits 1 when below under one reading where the requirements reach the product, Art. 69(2), and marks the horizons `requirements_apply`), `update_available_until()`, `retention_until()` (both readings, 1182/71 Art. 3) | Art. 13(8), 13(9), 13(13) |
| Inform the impacted users of an actively exploited vulnerability or severe incident | `user_information()` records the instant; no deadline is computed (the Regulation gives no hour count) | Art. 14(8) |

What this tool is NOT (and says so in every pack): a conformity assessment, CE marking, the official CSIRT/ENISA channel,
an objective time anchor (unless an RFC 3161 / OpenTimestamps token is attached), legal advice. Numbers such as "24 h"
are the law's; whether a given vulnerability is "actively exploited" is the manufacturer's determination — KEV/EUVD
membership is a signal this tool surfaces, not the determination.

Re-check of 30/11/2026 (what changed: the glossary, row 13 and the zone of four date fields; nothing in the obligations).
The weekly drift check went red on 30/11/2026.
- CRA SRP Glossary page "Version 1.7. Last update: 27 November 2026", fetched 2026-11-30T20:02:42Z (HTTP 200, 66 202
  bytes, sha256 6ef37c1ce3fb009c8bb7916fee7c22184877b7035ee47c1176b004aced8ee69a), extracted with `scripts/srp_glossary.py`
  (positive control: on the page of 12/11/2026 it reproduces `spec/sources/enisa_srp_glossary_20261112.json` byte for
  byte) into `spec/sources/enisa_srp_glossary_20261130.json`: 49 rows, 43 numbered fields, same rows and stage cells as
  1.6. Row 13 takes "Already exists"; v26, v26a, i37 and i38 read "(timezone derived from settings)" where three of them
  read "(UTC time)". Field by field, and how dates are treated, in `spec/SRP_FIELDS.md`.
- ENISA SRP page (fetched 2026-11-30T20:04:35Z; it now redirects to
  `…/vulnerability-services/eu-incident-response-and-cyber-crisis-management/single-reporting-platform-srp`): "On 17
  November 2026, the CRA SRP was upgraded to version 1.4. The documentation available on this site is currently being
  updated to reflect the changes." ENISA SRP FAQ: "Updated: 17 November 2026"; no time zone, "timezone" or "UTC" in it,
  nor in the AR guidance pages on registration, notification submission and interface functions ("Last updated: 12
  September 2026"), nor in the "SRP – AR User Manual" version 1.1 (55 pages) that the SRP page still links. The manual's
  own page ("Last updated: 17 November 2026") links version 1.4 (November 2026, 57 pages, sha256
  dcea4379167245b8dadf250e4e8ffdd9b41b4c5822538ddc0f0325d97fc3c5d6, fetched 2026-11-30T23:31:48Z), which names the
  setting, chapter 4: "To review the Time Zone, access the settings" and "You can toggle on the automatic set based on
  your location and save. This way, the time zone will be automatically detected based on your location."
- ENISA Legal Notice (https://www.enisa.europa.eu/about-enisa/legal-notice, fetched 2026-11-30T20:03:45Z, sha256
  7875f624fe36531f4097c4009b39d76fdf1a51567434c99e193b6cb5b60e7d1d), §1.2: "Reproduction of ENISA material published on
  this website is authorized, provided the source is acknowledged, unless it is stated otherwise." The glossary page
  states nothing otherwise; the vendored page and snapshot are acknowledged in `THIRD_PARTY_NOTICES.md`. (ENISA's pages
  carry a per-fetch nonce: the hash of a page names our fetch and can be recomputed only on a vendored copy.)
- Not re-read on 30/11/2026: the Regulation and the Commission acts (last read 17-18/11/2026).

Re-check of 23/12/2026 (what changed: the glossary, the format of row i31; nothing in the obligations).
The weekly drift check went red (run 50830303490).
- CRA SRP Glossary page "Version 1.8. Last update: 21 December 2026", fetched 2026-12-23T05:24:16Z (HTTP 200, 67 207
  bytes, sha256 8b03097c47e07d31db0a4e7e92e7626593e1c8bbe5a41b7e1615483f95e71bf5), extracted with `scripts/srp_glossary.py`
  (positive control: on the page of 30/11/2026 it reproduces `spec/sources/enisa_srp_glossary_20261130.json` byte for
  byte) into `spec/sources/enisa_srp_glossary_20261223.json`: 49 rows, 43 numbered fields, same rows and stage cells as
  1.7, no notes after the table. 8 differences with the version line: i31 "Expected format" "Free text" → "Select one:
  Yes/Unknown/No" and its guidance (a description shown by "Yes", mandatory, and by "Unknown", optional; hidden by
  "No"); the meaning of v26, v26a, i37 and i38 gains "All computations and sorting performed by SRP will always take in
  account UTC format."; that of 7a "Field locked for editing after the first submission." Field by field in
  `spec/SRP_FIELDS.md`.
- ENISA SRP page (fetched 2026-12-23T05:31:39Z, same address as on 30/11/2026): "On 15 December 2026, the CRA SRP was
  upgraded to version 1.6. The documentation available on this site is currently being updated to reflect the
  changes."
- ENISA Legal Notice (fetched 2026-12-23T05:23:30Z, sha256 125a1bb0ebc80668651007a51b5b795aa8740f55194b967383efe83d21c69422),
  §1.2, same text as on 30/11/2026: "Reproduction of ENISA material published on this website is authorized, provided
  the source is acknowledged, unless it is stated otherwise." The glossary page states nothing otherwise (its footer:
  "© 2026 by the European Union Agency for Cybersecurity", with a link to the Legal Notice); the vendored page and
  snapshot are acknowledged in `THIRD_PARTY_NOTICES.md`.
- The SRP page adds: "the most accurate remains always the FAQ and the AR User Manual". Both read on 23/12/2026
  (06:00–06:15 UTC). FAQ: "Updated: 17 November 2026", the date it had on 30/11/2026; the word "suspected" is not in it. AR
  guidance pages (registration, notification submission, interface functions): "Last updated: 12 September 2026".
  AR User Manual: its page reads "Last updated: 15 December 2026 - version 1.6"; the file "SRP - User Manual - ARs
  v1.6.pdf" (61 pages, sha256 8723ffd58c3c8dbb5b58e9c496073da3996f92a8d0606ee14ed56d01b75be6ed; cover "V1.6", "December
  2026", most page headers "Version: 1.3") has no text on row i31, and its picture of the early-warning form of a severe
  incident (page numbered 44) still shows "Incident is suspected by unlawful or malicious acts" as a free-text area
  "(max 255 characters)", the form of the glossaries 1.6 and 1.7. So on 23/12/2026 the choice "Yes/Unknown/No" and its
  description are stated by the glossary of 21/12/2026 only; the manual of 15/12/2026 does not show them. This tool
  follows the glossary, the newer document and the one that defines the fields (`spec/SRP_FIELDS.md`: "the rules follow
  the published glossary"); the weekly drift check reads the glossary only.
- Regulation (EU) 2024/2847 in CELLAR (SPARQL endpoint of the Publications Office, 23/12/2026), as on 18/11/2026: one
  amending act (Regulation (EU) 2025/327), one consolidated version (`02024R2847-20241120`), one proposal recorded as
  proposing to amend it (`52026PC0590`, not law, not read here). Corrigenda: R(01) to R(08). R(05) to R(08) exist in
  one language each and have no English version; they were not listed in the re-check of 17/11/2026, which searched
  English titles. Read on 23/12/2026 (sha256, first 16 hex digits): R(05), OJ L 2026/90148, 23.2.2026, Slovak
  (`a46e6b111fa2bbcf`): Art. 14(6), 16(2), 16(6); R(06), OJ L 2026/90243, 25.3.2026, French (`1a10095a1d834a6c`): Annex
  III, point 6; R(07), OJ L 2026/90667, 6.8.2026, German (`1759825386d9392f`): Art. 7(2)(b), 13(15), 17(1), 55(4),
  Annex VIII, Part III, point 3.2; R(08), OJ L 2026/90847, 9.10.2026, Slovenian (`be5f65b6c30536cb`): Art. 3(17),
  14(7) third subparagraph, point (c), the titles of Art. 21 and 22. They correct the wording of those language
  versions; the English text quoted here is not touched.
- Not re-read on 23/12/2026: the English text of the Regulation and the Commission acts (last read 17-18/11/2026).

Re-check of 29/12/2026 (what changed: nothing in the obligations; two Commission proposals read; the counters and statuses of
the portal read for `spec/SRP_SUBMISSION.md`). From today `scripts/legal_sources.py check`, weekly in
`.github/workflows/legal-sources-drift.yml`, asks for what moves in the acts and pages named here.
- Regulation (EU) 2024/2847, English text re-read (OJ L, 2024/2847, sha256
  fe0cca4a0caec50e7cf5a91432b94a19b211f86be8584fdba56372bdcea571ed; consolidated version `02024R2847-20241120`, sha256
  55e0efc4c6451553c7d440d45691bf49fbd2ea57406c88fb631ec84a88e4b8c3). Art. 14 as in the code: 24 and 72 hours from awareness;
  final report 14 days after a corrective or mitigating measure is available (vulnerability), one month after the incident notification
  (severe incident); Art. 14(6) sets no deadline for an intermediate report; no article extends a deadline when the platform is down.
- CELLAR (12:00-13:00 UTC), as on 23/12/2026: amended only by Regulation (EU) 2025/327 (`32025R0327`, read, sha256
  bf331ac48264118fb0461f793123a2726da88195a11d4bccb2075fd6326909da: Art. 13(4) and 32, nothing in Art. 14); corrigenda R(01) to R(08); one proposal recorded as
  proposing to amend it, `52026PC0590`. `52026PC1184` cites it.
- **COM(2026) 590** of 9.9.2026, 2026/0265(COD), "Public Procurement Act", a proposal, not law (sha256 of the act
  3640682c70482aa62f74f5be9d761bed173ea02ea011fc93ffdc3378feb70432): among its amending provisions, point (11): "Article 5 of Regulation
  (EU) 2024/2847 is deleted. References to Article 5 of Regulation (EU) 2024/2847 shall be construed as references to Article 68 of this
  Regulation". Its Art. 68(1) is about cybersecurity requirements in public procurement. To apply two years after its entry into force. Nothing on Art. 14.
- **COM(2026) 1184** of 10.12.2026, 2026/0390(COD), "establishing rules for product compliance, accreditation, and market surveillance", a proposal, not law (sha256 d26429c87cd98de6785d2e84ae371d9d0dbb178251047bf9b18b6e6e0971cb06). It does not amend this
  Regulation; its explanatory memorandum says the Cyber Resilience Act "might be the object of a later revision". Its Art. 121 lists the
  Single Reporting Platform of Art. 16 among the systems its data hub works with (point (h)); its Art. 109(9): "This Article shall not apply to the
  enforcement of the application of the requirements laid down in Regulation (EU) 2024/2847". To apply four years after its entry into force, with exceptions.
- ENISA SRP page: "upgraded to version 1.6" on 15 December 2026, as on 23/12/2026. FAQ: "Updated: 17 November 2026" (page as fetched, sha256
  7e9d6228b290bcd6a9989d61122e03ae9f230c22fe79d732fc57e02210ecd645). Question 18: with the wrong CSIRT "the notification may be invalidated and
  will need to be resubmitted to the correct CDaC". Question 25: when the platform is unavailable, "wait until it becomes available again and then
  submit"; it names no extension. Question 26: the 72-hour counter shows a "due date/time 48hrs after submission of the 24-hour Early
  Warning", which ENISA says it will change; for a severe incident the final report counter shows one month after the notification; for a vulnerability "no counter is currently implemented".
- ENISA, guidance page on submitting and updating a notification ("Last updated: 12 September 2026"): "An email and an alert will also be sent to
  you and all other ARs of the selected manufacturer, confirming submission of the notification". So the portal does send a confirmation by
  e-mail: it is what `cra attest --evidence email` is for. It is not a signed receipt, and nothing here treats it as one.
- AR User Manual: "Last updated: 15 December 2026 - version 1.6", the file read on 23/12/2026 (same sha256).
- European Commission, "Frequently Asked Questions (FAQs) on the conformity assessment regime under the Cyber Resilience Act" (its page: "Last update
  11 December 2026", sha256 of the page as fetched 1d9a0318c337dff681b70bc65a4b3c5244e96dcb2dff78678a8c53defe934159): it supports the
  "understanding of the conformity assessment framework" and is to be updated "regularly". **The document itself is not read here:** it lies under a
  path the robots.txt of ec.europa.eu forbids to automated readers; a person has to open it. This tool does no conformity assessment.
- Harmonised standards (CEN-CENELEC, ETSI): not re-read. The robots.txt of the CEN-CENELEC site forbids every automated reader, so no check of this
  project asks it: by hand only.
- Not re-read on 29/12/2026: the glossary (its own weekly check), the Commission guidance and the delegated and implementing acts (last read 17-18/11/2026).
