# Verifiers in other languages (by the same author as omega-cra-evol)

Three re-implementations of `cra verify`, written from the profile (not from each other), so that an auditor can
check a pack without running the producer's code:

| language | file | dependencies | signature layers |
|---|---|---|---|
| JavaScript | `js/cra-verify.mjs` | none (Node ≥ 18: `node:crypto` SHA3-256 + Ed25519) | yes |
| Go | `go/` (`go build`) | standard library only (`crypto/sha3` since Go 1.24, `crypto/ed25519`) | yes |
| Rust | `rust/` (`cargo build --release`) | `ed25519-dalek` for Ed25519; JSON parser, canonical encoder, SHA-256 and SHA3-256 are pure Rust | yes |

Canonical JSON = Python `json.dumps(sort_keys=True, separators=(",", ":"), ensure_ascii=True)`; the strict parser
refuses duplicate keys, NaN/Infinity, floats (integral ones such as `10.0` included: `JSON.parse` would silently make them `10`), integers outside ±(2^53-1), `+10` / `010`, raw control characters in strings, lone surrogates, a BOM, invalid UTF-8, nesting deeper than 512 and a ledger line whose content (exactly one terminator excluded — `\n` or `\r\n`; a blank line is ASCII space/tab only) exceeds 64 MiB
(the cryptovalid acceptance profile — `MaxLineBytes` in its Go verifier; the producer refuses to write such a line — the parser/encoder modules are cryptovalid's, same author, AGPL). Same command line and the same JSON
verdict shape as the Python reference:

```
node verifiers/js/cra-verify.mjs pack.json [--ledger l.jsonl] [--trust-store trust.json] [--log-pubkey <hex>] [--require-sources]
./cra-verify pack.json …                      # Go / Rust binaries
```

From JavaScript, `verifyPack(path, options)` takes the options `ledgerPath`, `trustStore`, `logPubkeyHex` and `requireSources`. An option of
another name, or options that are not an object, is the caller's error and throws a `TypeError` that names it (0.17.0): it is never a receipt.

**Notices (2026-11-12).** The three verifiers check the chain, the record digests, the anchor, the signatures and the tip;
none of them reads the SRP fields of a notice or the glossary it was built under — `cra check-notice` (Python) does
that. A `cra_srp_notice` record is digested as written, so the `glossary_version` key added on 2026-11-12 needs no
change here: measured the same day, `differential.py --require js,rust` 186 cases, 0 divergences (Go not measured
locally: no Go toolchain on the machine).

**Closed schema (2026-10-10, aligned in the three on 2026-10-11).** The pack's top level (`pack-schema` layer), every ledger
entry's top level (`ledger-schema` layer) and the signature sidecar (`producer-signature` detail) are closed objects — the same
lists as the reference (`PACK_KEYS`, `ENTRY_KEYS`, `SIDECAR_KEYS` in CHANGELOG), the same words, a key nobody defined NAMED.
Nine `closed_*` cases in the oracle carry a declared outcome with the detail that names the key; `closed_schema_mutants.py` is
a generative, differential bench over the rule (`python3 verifiers/closed_schema_mutants.py --quick`; `--tree DIR` measures
another copy). Measured 2026-10-11: 186 cases, 0 divergences (JS, Go, Rust); the same oracle against the three verifiers of
0b83a3f (before the alignment): 39 divergences; the bench: 90 mutations GREEN, 31 silent passes per verifier on 0b83a3f.

**Core fields (0.14.0, written 07/12/2026).** The rule of cryptovalid-opencore SPEC_EVIDENCE_FORMAT v0.17 §2.1
(cryptovalid-opencore 0.30.0, the version on PyPI on 07/12/2026), written here without code from it. Every ledger entry carries
the five fields of `ENTRY_KEYS` — `data`, `idx`, `prev_hash`, `self_hash`, `ts` —, `ts` is a JSON string and `data` a JSON
object. A field present with the value `null` is present, not missing; `ts` or `data` null is of the wrong type. The content
of `ts` is not checked (v0.17 §2.1 does not make it normative either). An entry that breaks the rule breaks the chain in the
four verifiers: the first failure that entry adds to the `ledger-chain` detail is `entry <n>: missing_field:<keys>`,
`entry <n>: bad_type:<keys>` or `entry <n>: missing_field:<keys>; bad_type:<keys>` (keys in code-point order joined by `,`;
`<n>` the entry's position, counted from 0), followed by that entry's other failures (an absent `idx`, `prev_hash` or
`self_hash` keeps its earlier reasons too). The receipt's state is `ledger_anchor: contradicted` with the reason
`chain_broken` (the states vocabulary `cra-evidence/states-1` is unchanged). The writer (`Ledger.append`) refuses a `data`
that is not an object and a `ts` that is not a string, and does not continue a ledger with an entry that breaks the rule.
An entry with a key outside `ENTRY_KEYS` stays an `entry_unknown_member` (`ledger-schema` layer), as since 2026-10-10; in the
Python library (`Ledger.verify`, and the writer before it continues a ledger) it is `entry <n>: unknown_field:<keys>`, after
the entry's core reason. A declared difference from v0.17 §2: the optional attestation fields of cryptovalid (`signature`,
`signer`, `tsa_token`, `signature_pq`, `signer_pq`) are not in `ENTRY_KEYS` and are refused like any other key, because here
`self_hash` covers every key but itself (cryptovalid §3 leaves those five out of the hash).
Measured on 0.13.3 (6e935f8) on 07/12/2026: an entry appended after the anchor without `ts`, without `data`, without both, with
`data` a list, null, a string or a boolean, or with `ts` a number, null, a boolean, an object or a list, its `self_hash`
recomputed, verified `anchored` in the four verifiers and in the Python CLI: 12 of the 18 `core_*` cases of
`differential.py`. The other six: the well-formed entry (positive control, `anchored` before and after), four
that already failed, without a named reason (no `idx`, no `prev_hash`, no `self_hash`, `idx` true), and the entry without
`ts` after an earlier broken entry (FAIL before and after, for the earlier break).

`verifiers/differential.py` builds 227 fixtures (225 on 0.18.0, 223 on 0.17.0, 206 on 0.16.0, 186 on 2026-10-11, 169 before) with the Python library — intact (unsigned, signed, trusted, with a
signed tip, ledger elsewhere, an ingested SBOM with its generator document stored) and tampered (pack field, re-hashed
pack, broken record digest, re-linked chain, sidecar signer/fingerprint rewritten, wrong trust store, truncated /
unsealed tail under a trusted log key, wrong log key, ledger required but missing, NaN and duplicate-key lines, empty
ledger, non-object pack, path traversal in `ledger_file`, one byte appended to a stored SBOM source document, a
source document absent with and without `--require-sources`, hostile `source.sha256` values — int, object, null, empty, upper-case hex, path traversal, non-ASCII — `--require-sources` with the ledger missing, a stored document made unreadable, duplicate keys in the pack / sidecar / tip, a tip whose `kind` or `log_pubkey_hex` was rewritten, integral floats in pack / ledger / tip, a non-string sidecar fingerprint, a non-UTF-8 pack, a relocated ledger with and without its `.sources/`, and three unreadable trust stores — duplicate key, not an object, non-string value — on which every verifier must exit 2 without a verdict; tip `entries` as a string or a bool, `log_pubkey_hex` empty / null / non-string, non-ASCII hex or instant strings in sidecar and tip, a non-string `signer_id` signed by the real key, a pack without `pack_sha3` next to an anchor without a hash, a CRLF ledger, Unicode-space "blank" lines, `\r` padding, integers beyond 2^53-1 in pack / sidecar / tip, non-UTF-8 bytes in sidecar / tip / trust store / ledger, a sidecar that is a directory or unreadable, `ledger_file` non-string or with a slash, `honest_scope` as a list, `+10` / `010` / a raw control character / a BOM / a lone surrogate escape in the pack, a sidecar missing a signed field, a `\r\r\n` line, a dangling-symlink sidecar, nesting at exactly 512 (accepted) and 513 (refused) in a ledger line and in a pack, keys named `__proto__` with the digest recomputed and untouched, signature hex with a space / a `+` / a trailing character / upper case, a sidecar signed by the real key over a missing or null or non-instant `signed_utc`, an ingested-format record without a hash under `--require-sources`, an unreadable ledger, and six CLI boundary cases — empty or missing values of `--ledger` / `--trust-store` / `--log-pubkey` — on which the Python CLI too must exit 2, a pack whose name makes the sidecar name exceed NAME_MAX, a blank line at exactly 64 MiB and one byte more, an unknown flag / an abbreviated flag / a second positional (exit 2 in all four, the Python CLI included), `--log-pubkey=<hex>` with the right and the wrong key, a pack reached through a symlink and `..`, a pack path with a trailing slash or `/.`, a record re-chained coherently with a stale `record_sha3` (the binding layer and the declared ledger state see it, the chain itself does not), a value flag followed by a flag, a pack named `-`, a stored source path that is a directory / a symlink to one / a dangling symlink, an explicit `--ledger` reached through a symlink and `..` with the real copy tampered and an intact copy where a lexical join would look, and — since 25/09/2026 — the twenty-one cases of the next paragraph) — and requires every verifier to return the same
`(ok, authenticity, anchored)`, the same `assessed` (since 25/09/2026) **and the same set of failing layers** (since 0.3.0: a FAIL for the wrong reason is a
divergence). CI runs it with all three present; a missing verifier is a failure, not a skip. Measured on 29/09/2026: 169 cases, 0 divergences (the 139-case set of 21/09/2026 measured 0 divergences again on HEAD `51ecbb3` on 25/09/2026, before this change; `CRA_ORACLE_BIG=1`: 180 cases, 0 divergences, measured 29/09/2026 — BIG mode adds four documents at exactly the 64 MiB bound (pack, sidecar, tip, trust store: `trusted-signed` in the five rows) and seven big-line ledgers: a record line of exactly 64 MiB of content accepted and one byte more refused, a blank line of exactly 64 MiB accepted and one byte more refused, two 65 MiB lines, 66 MiB of `\r` padding); ablations: a JS verifier that accepts any stored bytes → 1 divergence, the pre-fix Go verifier that skipped a non-string hash → 2 divergences, both caught.

**The kind of a record (0.17.0, 25/12/2026).** `data.kind` of every ledger entry is a non-empty string. The binding of a record
(`record_sha3`), the anchor and the SBOM source documents are looked for by kind, so an entry whose `kind` is absent or
is not such a string was passed over: until 0.16.0 a record with `"kind": ["cra_sbom"]` and a false `record_sha3` gave
`ledger-chain` PASS, "records bound", in the four verifiers (measured on 2026-12-25). Now it is a FAIL of `ledger-chain`
(`record_unbound` in the receipt); `cra verify-seal`, `cra check-notice` and the locker, which also look for records by kind,
refuse such a ledger. A kind that is a string this version does not know is another record's: it is not judged, and
`ledger-chain` says how many there are and the `idx` of the first.

**The record of a submission (0.18.0, 29/12/2026).** `cra_srp_submission` (spec/SRP_SUBMISSION.md) is a kind the four know: its
`record_sha3` is recomputed. Its content (closed keys, the deadline of the law beside the counter of the portal) is checked in Python only,
as that of a notice is.

**The member `inputs` of a record (0.19.0, 31/12/2026).** `cra` writes in its records which bytes it read (spec/INPUTS.md). The four recompute `record_sha3`
over it, as over every key, and do not judge it; verifiers of earlier versions do the same. No code of the verifiers changed; two cases of the oracle cover it.

**`source-documents` layer (0.3.0).** For every `cra_sbom` record whose `source.sha256` is set, the file
`<ledger>.sources/<sha256>.json` next to the ledger is re-hashed (SHA-256 of the raw bytes — no JSON re-parsing, so a
generator document with floats is checked byte-exact): a mismatch is a FAIL; an absent file is a SKIP that says how
many documents are hash-only, or a FAIL with `--require-sources`. A `sha256` that is present and not a lower-case 64-hex string is a FAIL, never a path (null or empty = no hash recorded); so are, from 0.17.0, a `source` that is not an object (absent or null = none) and, without a hash, a `source.format` that is not a string;
`--require-sources` with no ledger next to the pack is a FAIL, like `--log-pubkey`. A stored document above 256 MiB is refused unread.

**Files a verifier reads (25/09/2026, released in 0.3.2).** Every file — pack, sidecar, ledger, tip, trust store, stored source
document — is opened without blocking (`O_NONBLOCK | O_NOCTTY`) and read only if the open descriptor is a regular file
(`fstat`); a FIFO, a device (`/dev/zero`, directly or through a symlink), a socket or a directory is `not a regular
file`, with the outcome an unreadable file has in that position (`pack-json` / `producer-signature` / `ledger-chain` /
`signed-tip` FAIL, exit 2 with no verdict for the trust store). Presence is one rule in the four: `lstat` ENOENT/ENOTDIR
= absent, anything else is present and must read as a regular file — so a `ledger_file` that names a FIFO or a directory
is a `ledger-chain` FAIL, not a SKIP. Every JSON document — a ledger line, the pack, the sidecar, the tip, the trust
store — is bounded by the same `MAX_DOC_BYTES` = 64 MiB (67108864 bytes, the ledger-line bound of the cryptovalid profile):
a larger file is refused unread (`larger than 67108864 bytes`), on the `fstat` size and again if more can be read. The
bound caps what is READ, not what parsing costs: a 64 MiB document of tiny values (`[{},…]`, `[0,…]`) reached, measured on 25/09/2026, 1.8 GB (Python), 2.6 GB (Node, V8 abort), 2.9 GB (Go), 4.0 GB (Rust), and under RLIMIT_DATA 1.5 GB it ends in a crash in JS / Go / Rust and a `verifier-exception` in Python — the same holds for a ledger line (same parsers, read in the code, not measured); closing it needs a change to the acceptance profile (a lower bound or a bound on the number of values), left to the author. Above the bound and on `/dev/zero` the peak is 10–48 MB and the outcome identical in the four. Measured before the change (HEAD `51ecbb3`,
RLIMIT_DATA 1.5 GB): a FIFO blocked all five rows (library, CLI, JS, Go, Rust) on the pack, the sidecar and the trust
store; `/dev/zero` ended in MemoryError / abort / exit 2 / "out of memory". An internal error is a single
`verifier-exception` layer with `assessed: false` in the four (Go `recover`, JS `catch`, Rust `catch_unwind`; measured
before: JS and Go gave a plain FAIL without `assessed`, Rust exited 101 without a verdict); `CRA_VERIFY_INJECT_FAULT=1`
raises one inside the guarded verification (a test hook: it can only ever produce that inconclusive FAIL). Twenty-one oracle
cases carry a DECLARED outcome checked on every row, the Python CLI included (reason included: agreeing with the reference is not enough), so a rule is red even when the five are wrong
alike: FIFO and `/dev/zero` for pack, sidecar, ledger (with `--log-pubkey` and implicit), tip and trust store, a stored
source document on `/dev/zero`, one byte over the bound for pack / sidecar / tip / trust store, `fingerprint: null`
(FAIL: the signer never writes it; absent = not declared) and absent (verifies), an injected internal error on an intact
pack, a `ledger_file` with a NUL (malformed in the four). Hazard rows run with a 20 s timeout and RLIMIT_DATA 1.5 GB per child. Ablation (25/09/2026, each control removed alone, in each verifier): regular-file check (pre-open `stat` + `fstat`, removed together) → 13 cases red; `O_NONBLOCK` with the `stat` → 6; size bound → 4; presence rule → 6; fingerprint → 1; `assessed` → 1; NUL rule → 1. Removing only the `stat` or only the `fstat`, or only `O_NONBLOCK`, turns nothing red: they back each other up against a swap between check and open, which no case reproduces.
The trust store (`--trust-store`) is parsed with the same strict rules and must be an object of strings; otherwise every verifier
exits 2 with no verdict (a lax reader would take the last of two duplicate `signer_id` entries and answer `trusted-signed`).

**Ed25519 (0.17.0, 25/12/2026).** The four apply one rule before and after their library: a key that RFC 8032 §5.1.3 does not
decode, or of small or mixed order, is refused, and so is a signature whose R does not decode or is of small order. The
libraries differ there: measured on 2026-12-25, OpenSSL 3.0.22 (`openssl pkeyutl`), and the four verifiers of 0.16.0, took signatures under the
seven mixed-order forms of one key and one with R = the identity. `tests/test_ed25519_order_20261225.py` holds the cases;
the CI runs it with the Go and Rust binaries. The Go and JavaScript arithmetic (`go/ed25519order.go`, the `ed*` functions of
`js/cra-verify.mjs`) is omega-evidence's (same author, Apache-2.0); Rust uses `ed25519-dalek` and `curve25519-dalek`.
