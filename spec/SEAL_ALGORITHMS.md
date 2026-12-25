# Signature algorithms of a long-term seal record (2026-12-11)

Status: normative for `omega_cra_evol.longterm`, `cra seal` and `cra verify-seal` from 0.15.0. Written before the code.

A seal record (`format: "CRA-LTA-1"`, unchanged) names its signature algorithm in `alg`; `pub` and `sig` are lower-case
hex. Up to 0.14.0 the package had one algorithm, `ed25519`, which its default policy stops trusting at
2036-01-01T00:00:00Z (NIST IR 8547, `spec/LEGAL_BASIS.md`): inside the ten years of a seal made today.

1. **`ed25519`** — unchanged: `pub` 32 bytes, `sig` 64 bytes, over the 32-byte digest of the record
   (`LongTermEvidence._msg`). From 0.17.0 (25/12/2026) a `pub` that RFC 8032 §5.1.3 does not decode, or of small or mixed order, and
   an R (the first 32 bytes of `sig`) that does not decode or is of small order are not valid; until 0.16.0 only a `pub` of small
   order or with y >= p was refused.
2. **`id-MLDSA65-ECDSA-P384-SHA512`** — the composite signature of RFC 10073 (Proposed Standard, November 2026) with ML-DSA-65
   (FIPS 204) and ECDSA on P-384, over the same 32-byte digest, with the context string `CRA-LTA-1` (9 ASCII bytes):
   a signature made with the same key for anything else is not a seal. `pub` is the 2049 bytes of §4.1 (ML-DSA-65 key,
   then the uncompressed point), `sig` the 3309 bytes of ML-DSA-65 then the ECDSA signature in DER (§4.3). It is valid only
   if both signatures are. The default policy gives it no expiry, and `policy_note` says so.
   Not strongly unforgeable (RFC 10073 §9.2.2): of an ECDSA half (r, s) also (r, n − s) verifies, so the `sig` of the last record
   can be changed into another valid one without the key, over the same content; the ledger entry's hash covers the bytes written.
3. **Keys.** A key file holds the private key as hex in one line: 32 bytes for `ed25519` (the seed, as before), 96 bytes for
   the composite (§4.2: the ML-DSA seed, then the P-384 key as ECPrivateKey with the curve and without the public key).
   The length says which; anything else is refused without repeating it. `cra keygen --alg id-MLDSA65-ECDSA-P384-SHA512 <path>` makes one.
   `cra seal --seal-key <file>` signs the record with it; without the option the key is `--tip-key`, as before. The
   signature of the chain tip and of a pack stay Ed25519.
4. **Renewal.** `cra seal --renew <previous seal> --seal-key <composite key>` adds a composite record over an `ed25519` one: the new
   signature covers the whole chain before it.
   As before 0.15.0, a chain of more than one record is `ok` only when the time of each record is verified: `cra seal --renew` and
   `cra verify-seal` exit 1 ("rests on UNVERIFIED timestamps") unless every record, the first too, has an RFC 3161 token
   (`--ts-source rfc3161`) and `--tsa-cert` pins its TSA.
5. **A signature that cannot be checked here is not an invalid one.** Without the `cryptography` package, or with one that
   has no ML-DSA (before 48, or built on a library without it), the record's reason is `record <i>: signature not checked here (…)`
   and the result carries `signatures_not_checked`, the list of those records; `ok` is false. `cra verify-seal` exits 74
   when that is all that is missing, 1 when something that was checked fails. Until 0.14.0 the reason was
   `invalid signature (chain tampered)`, also for an intact seal (measured on 2026-12-11), and the exit was 1.
6. **Closed form.** A record has the fields `alg`, `anchor`, `ephemeral_key`, `hash`, `pub`, `rehash`, `sig`, `t`, `token_b64`,
   `token_sha3`, `ts_source`; a seal `evidence_digest`, `format` (`CRA-LTA-1`, also when absent), `records`, `spec_ref`. They
   are all that any release since 0.1.0 wrote. From 0.15.0 any other field of a record, signed or not, is a reason of failure
   (`record <i>: field not in the closed record: …`); any other field or format of the seal is a malformed seal
   (`ValueError`; exit 1 of `cra verify-seal`), also for `cra seal --renew`, whose file may not repeat a key. Until
   0.14.0 they were accepted without a word. So is, from 0.15.0, a known field with a value that `seal` never writes
   (`record <i>: value not of the closed record: …`): `t` other than Python's `repr` of a finite float, `ts_source` other than
   `asserted`, `ots`, `rfc3161`, except the form 0.1.0 to 0.8.0 wrote (the name given to `cra seal --ts-source`, any
   string, the empty one too, always with a non-empty `token_b64`): such a record keeps verifying, is listed in the result's
   `legacy_ts_source`, and its time is never attested (only `rfc3161` is). A name that is not a string stays refused: only a
   call of the Python API of those releases against its type could write one (measured on 2026-12-17 with the code of
   each tag from v0.1.0 to v0.8.0); an `ots` or `rfc3161` record without `token_b64`, `anchor` other than
   `cra-lta-time-anchor/1`, `ephemeral_key` not a boolean, `rehash` or `token_b64` not a string. An absent `ts_source`,
   `ephemeral_key`, `rehash` or `hash` is read as before. `cra seal --renew` refuses a file that holds no record to renew.

Not done: the JavaScript, Go and Rust verifiers of this repository do not read seals, with any algorithm.
