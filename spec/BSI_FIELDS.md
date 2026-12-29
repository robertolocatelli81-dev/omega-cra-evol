# The data fields of BSI TR-03183-2 v2.1.0, one by one

Status: 1, written on 29/12/2026 before the code; released with 0.18.0. `cra bsi-fields FILE` reads one SBOM and says, for each data field of the
guideline, in how many components it is and in which it is not. It writes nothing in the ledger, contacts nothing and changes no verdict of `cra sbom`.

Text read: BSI TR-03183-2 "Software Bill of Materials (SBOM)", version 2.1.0 of 2025-08-20, fetched from bsi.bund.de on 29/12/2026, sha256
`dda0ccd9b6148571d1d12241a1618b30027f22bc15e24248fdd21a011e62845c` (the same file as on 18/11/2026).

## 1. What the answer is, and is not

- It is not a statement that an SBOM fulfils the guideline, and the CRA does not make the guideline binding (spec/SBOM_INGEST.md). §5.1 (is the
  dependency resolution deep enough?), §6.1 (is the licence the right one?) and the truth of a value cannot be read from the document.
- `missing` means: not found where §8.2 (tables 8 to 12) puts the field in that format. §8.2 is in the appendix, which the guideline calls helpful, not
  normative; a value written elsewhere is outside this check. Two frequent cases: `components[].hashes` with SHA-512 (§8.2 has it in the external
  reference `distribution`), and `supplier` (§3.2.9 tells a supplier from a creator).
- Some of the "missing" may be allowed, and the document does not say which. A **logical** component (§3.2.2) needs no filename, hash, executable,
  archive or structured property; a component that is only **identified** (§3.2.4) needs creator, name, version and other unique identifiers. Neither
  has a mark in the formats. Each field therefore carries `not_required_for`, and the reader decides.

## 2. Documents

CycloneDX JSON and SPDX JSON or JSON-LD, read and refused exactly as `cra sbom` does (spec/SBOM_INGEST.md: schema, repeated identifiers, in-toto
wrapper). §4 asks CycloneDX 1.6 or higher or SPDX 3.0.1 or higher, valid to its specification. Below that §8.2 gives no place for the fields:
`format_minimum_met` is false, no field is assessed (`fields` is `null`), exit 1. When the schema could not be checked (`jsonschema` not installed),
`document_valid` is false and the exit is 1.

## 3. Components

- CycloneDX: `metadata.component` (the primary component) and every item of `components`, at any depth, under either.
- SPDX 3: every Package element; the primary one is a `rootElement` of the SpdxDocument or of the Sbom.
- A document without a primary component lacks one: §3.2.1 makes it a component of the SBOM. `primary_component` is false, exit 1.
- A component other than the primary with an external reference `bom` (CycloneDX), or described by an Sbom element with an external reference
  `buildMeta` (SPDX), is a **referenced** component: only creator, name and version are asked (§3.2.5).

## 4. Fields

| Field | Clause | CycloneDX (§8.2) | SPDX 3 (§8.2) | Not required for |
|---|---|---|---|---|
| `sbom_creator` | §5.2.1 | `metadata.manufacturer`: `url` or `contact[].email` | e-mail or URL identifier of a `createdBy` agent of the document | |
| `sbom_timestamp` | §5.2.1 | `metadata.timestamp` | `created` | |
| `creator` | §5.2.2 | `manufacturer`: `url` or `contact[].email` | the same of an `originatedBy` agent | |
| `name` | §5.2.2 | `name` | `name` | |
| `version` | §5.2.2 | `version` | `software_packageVersion` | |
| `filename` | §5.2.2 | property `bsi:component:filename` | `name` of the distribution file | logical, identified |
| `dependencies` | §5.2.2 | an entry of `dependencies` for its `bom-ref`, which may be empty | a relationship `dependsOn` or `contains` from it | identified |
| `dependencies_completeness` | §5.2.2 | a `compositions` entry naming it, `aggregate` other than `not_specified` | `completeness` on each of those relationships | identified |
| `distribution_licences` | §5.2.2, §6.1 | `licenses` with `acknowledgement: concluded` | `hasConcludedLicense` | identified |
| `sha512` | §5.2.2 | SHA-512 in the external reference `distribution` | SHA-512 of the distribution file | logical, identified |
| `executable`, `archive`, `structured` | §5.2.2 | property `bsi:component:…` | `software_additionalPurpose` of the distribution file | logical, identified |
| `sbom_uri` | §5.2.3 | `serialNumber` | `spdxId` of the Sbom | |
| `source_code_uri` | §5.2.4 | external reference `source-distribution` | reference `sourceArtifact` of what `generates` it | |
| `deployable_uri` | §5.2.4 | external reference `distribution` | reference `binaryArtifact` of the distribution file | |
| `other_identifiers` | §5.2.4 | `cpe`, `purl` or `swid.tagId` | identifier `cpe22`, `cpe23`, `swid` or `packageUrl` | |
| `original_licences` | §5.2.4, §6.1 | `licenses` with `acknowledgement: declared` | `hasDeclaredLicense` | |
| `effective_licence` | §5.2.5 | property `bsi:component:effectiveLicense` | relationship `other` with comment `hasEffectiveLicense` | |
| `source_code_hash` | §5.2.5 | a hash in the external reference `source-distribution` | a hash of what `generates` it | |
| `security_txt` | §5.2.5 | external reference `rfc-9116` | reference `securityOther` | |

Values. An e-mail address has one `@` between two parts without spaces; a URL is `http` or `https` with a host. `NOASSERTION`, `NONE` and an empty text
are not values. A version that is a range (`^1.2`) is not a version (spec/SBOM_INGEST.md, "The floor counts versions"). A filename has no `/` or `\`
(§5.2.2, "not its file system path"). The properties have exactly the two values of §5.2.2. A licence is an SPDX licence expression (SPDX
3.0.1 annex B) or one identifier, of the licence list this package carries or `LicenseRef-…`; a free name is not, and the name after `WITH` is not looked up. A SHA-512 has 128 hexadecimal digits. A property given twice with different values is no value.

SPDX. The distribution file is a File element that is the target of `hasDistributionArtifact`. The guideline writes `executable` or `archive` there when true
and nothing when false; the property is read as given only if the `comment` of the file names `BSI TR-03183-2`, as in §8.2, and `structured` only if
exactly one of `container` and `firmware` is there. Names are those of the SPDX 3.0.1 schema where §8.2 spells them otherwise (`externalIdentifers`,
`SourceArtifact`, `packageURL`, `binaryArtifact` as a property).

## 5. Answer

`required` has for each field `clause`, `asked` (how many components), `found`, `missing`, `missing_in` (the first 10, `name@version`) and `not_required_for`.
The fields of §5.2.3, §5.2.4 ("if it exists") and §5.2.5 ("MAY") are in `if_it_exists` and `optional` with `found` and `not_found`: a document cannot say
whether the information exists, so they are never counted as missing. Exit 0: a valid document in a version of §4, with a primary component and no required
field missing; 1: otherwise; 2: the document is refused.

## 6. Change log

- 1 (29/12/2026): first version.
