# The time anchor of a long-term seal record — `cra-lta-time-anchor/1` (2026-11-15)

Status: normative for `omega_cra_evol.longterm` (`LongTermEvidence.seal`, `cra seal`) and `omega_cra_evol.time_anchor`
from 0.12.0. Written before the code (15/11/2026); §5 steps 7–8 and §7 amended before the code of 0.13.0 (17/11/2026, §8);
§3 and §5 steps 7–8 amended again before the code of 0.13.0 (18/11/2026, §9); §5 steps 7–8 and "The day" amended with the
code of 0.17.0 (25/12/2026, §11). It defines what the RFC 3161 token of a seal record
stamps, which time the record carries, and how a verifier checks both against a TSA it pins. Until now no token was
verified by this package: `LongTermEvidence.verify` called a `timestamp_trust_fn` the caller had to write, and the
package shipped none (its own tests passed `lambda r: True`, which accepts anything, the string `not base64!` included).

## 1. Scope

A seal (`format: "CRA-LTA-1"`, unchanged) is a chain of records over one evidence digest `D` (64 lowercase hex,
SHA3-256 of the pack). This text applies to the records with `ts_source: "rfc3161"`. `asserted` records carry no token;
`ots` tokens keep the shape check of 0.9.0 and no binding is defined for them here.

## 2. What the token stamps

Record `i` of a chain carries `"anchor": "cra-lta-time-anchor/1"`, and its token's `TSTInfo.messageImprint` is

    hashedMessage = H( "cra-lta-time-anchor/1\n" || canon([D, records[0..i-1], own_i]) )

- `canon` is the canonical JSON of `longterm.py` (`json.dumps(obj, sort_keys=True, separators=(",", ":"),
  ensure_ascii=True)`), encoded as UTF-8 (ASCII by construction);
- `records[0..i-1]` are the previous records of the chain, whole (their tokens and signatures included): a renewal's
  token says that the whole chain before it existed at its time, the point of a renewal (RFC 4998 §5.2, Hash-Tree
  Renewal, hashes the data objects together with all previous Archive Timestamp Chains and timestamps that again);
- `own_i` is the object of the record's own fields that exist before the token is requested: `alg`, `anchor`,
  `ephemeral_key`, `hash`, `pub`, `rehash`, `ts_source` — not `t` (taken from the token, §3), `token_b64`, `token_sha3`
  (the token itself) or `sig` (made after the token: the record's signature covers the token);
- `H` is SHA-256 (OID 2.16.840.1.101.3.4.2.1) or SHA3-256 (2.16.840.1.101.3.4.2.8), the token's `hashAlgorithm`; any
  other algorithm is refused. SHA-256 is admitted because public TSAs refuse SHA3-256: on 15/11/2026 freetsa.org and
  timestamp.digicert.com answered `Rejected` to a SHA3-256 query and `Granted` to a SHA-256 one.

The domain line makes the imprint useless as the digest of anything else this package hashes.

## 3. The time

The record's `t` is the token's `genTime`, as seconds since 1970-01-01T00:00:00Z: the calendar seconds of
`YYYYMMDDhhmmss` (UTC), then the fraction digits of `genTime` if any, read as the decimal string `"<seconds>.<fraction>"`
and stored as `repr(float(...))` (the representation `longterm.py` uses for every `t`). A record with this anchor whose
`t` differs from that value is refused (§5). `genTime` must be a GeneralizedTime of RFC 3161 §2.4.2 (UTC, `Z`, no
trailing zero in a fraction).

**The authority is `genTime`, not `t` (0.13.0, 18/11/2026).** `t` is a rendering of `genTime` as a binary double and
loses what is below the double's spacing: 2⁻²² s (about 0.24 µs) for every `t` from 2004-01-10T13:37:04Z to
2038-01-19T03:14:08Z (2³⁰ to 2³¹ seconds). RFC 3161 §2.4.2 allows a fraction of any length, so two different
`genTime` can have the same `t`: measured on 18/11/2026, `…31.1234567Z` and `…31.1234568Z` (and `…31.12345678Z`,
`…31.12345679Z`) all give `t = 1794995431.1234567`, while `…31.123456Z` and `…31.123457Z` stay apart. The record keeps
`t` in that form (the format does not change, and §5 step 6 still asks it), but no answer of this package rests on `t`
where the two differ: the time a verifier reports for an attested record is the `genTime` string itself (the `detail`
of the record's accepted entry in `fn.log`), and the order of two consecutive records that both carry an anchored
`rfc3161` token whose `genTime` this package reads and renders as their `t` is the order of the exact values of their
`genTime` (a decimal number, never a float; with no trailing zero in the fraction, two `genTime` have the same value
exactly when they are the same string). Any other pair of records is ordered by `float(t)`, as before. Effect: a
renewal whose `genTime` is earlier than the previous record's by less than the spacing had the same `t` and passed the
order check of `LongTermEvidence.verify` (`timestamp not monotonic`); from 0.13.0 it is refused. The other direction
cannot happen: rounding to the nearest double keeps the order, so `float(t)` never says "earlier" where the exact values
say "not earlier". The algorithm policy (`trusted_at`, NIST IR 8547 dates) still reads `float(t)`: its dates are whole
days.

## 4. Sealing

`LongTermEvidence.seal(signer, t, ts_source="rfc3161", token_b64=...)`:

- the token's shape is checked as since 0.9.0 (a TimeStampResp granted, or a TimeStampToken, with an id-ct-TSTInfo);
- its imprint must be §2's for this record and this signer, else `TokenRefused` naming the imprint expected;
- `t` may be `None` (taken from `genTime`) or equal to §3's value; any other `t` is refused;
- the record gets `"anchor": "cra-lta-time-anchor/1"`.

`LongTermEvidence.anchor_imprint(signer, hash_alg, stronger_digest, tsa_hash)` gives the hex of §2 before the token is
requested; `cra seal --print-imprint` prints it (it needs the sealing key, `--tip-key`: an ephemeral key is made at seal
time and cannot be known in advance).

**Changed:** a `rfc3161` token whose imprint is the bare digest `D` — the only shape `cra seal` accepted from 0.9.0 to
0.11.1 — is refused at seal from this version: it says that `D` existed, not that this record or this chain did, and a
verifier of §5 refuses it (`digest_only_binding`). Seals written before keep verifying as before (§6).

## 5. Verification

`omega_cra_evol.time_anchor.make_timestamp_trust_fn(lte, tsa_certs)` returns the `timestamp_trust_fn` that
`LongTermEvidence.verify` calls on each record. `tsa_certs` are the TSA certificates the verifier pins (paths or PEM/DER
bytes: the TSA certificate or a CA above it); without one the function cannot be made (a token checked against the
certificate it carries proves nothing about who issued it). For each record, the first check that fails gives the closed
reason, written to `fn.log`, and the function returns `False`:

1. `record_not_in_chain` — the record is not one of `lte.records`;
2. `ts_source_not_rfc3161` — `asserted` or `ots`: not attested by this function;
3. `digest_only_binding` — a `rfc3161` record without `anchor` (sealed 0.9.0–0.11.1); `anchor_unknown` — another value;
   `unknown_field` — a field outside the closed list `alg`, `anchor`, `ephemeral_key`, `hash`, `pub`, `rehash`, `sig`,
   `t`, `token_b64`, `token_sha3`, `ts_source` (a field the token does not stamp is never accepted with the record);
4. `token_missing`, `token_not_base64`, `token_malformed` — no token, not strict base64, not an RFC 3161 token by the
   shape check of 0.9.0 or with a `genTime` outside §3's form;
5. `imprint_mismatch` — the token's hash algorithm is not one of §2's, or its hashedMessage is not §2's for this record;
6. `t_not_gen_time` — `t` is not the string §3 defines (`repr` of the float of genTime: `" 1.0"`, `"+1.0"`, `"1"` for
   `"1.0"` are refused, though `float()` reads them as the same number);
7. `signature_invalid` — the token's CMS signature does not verify (`openssl cms -verify -noverify`, with the pinned
   certificates as candidate signers; the certificate it verified with is the signer certificate of step 8). From
   0.15.0 also a token whose signature verifies and is made over anything but SHA-2 or SHA-3 (the `digestAlgorithm` of
   each SignerInfo, RFC 5652 §5.3, must be one of the ten identifiers 2.16.840.1.101.3.4.2.1 to 2.16.840.1.101.3.4.2.10:
   SHA-256, SHA-384, SHA-512, SHA-224, SHA-512/224, SHA-512/256, SHA3-224, SHA3-256, SHA3-384, SHA3-512; from 0.17.0
   SHA-224 before 2029-01-01 only, SHA-512/224 and SHA3-224 on no day, on the day of "The day" below), or whose
   `digestAlgorithm` this package does not read: `-auth_level` of step 8 looks at the certificates of the chain, not at
   the token's own signature (measured on 2026-12-17 with OpenSSL 3.0.22: until then a token signed by an RSA key over
   MD5 or SHA-1, under a chain signed with SHA-256, was attested). The list is closed because openssl also reads the
   identifier of a signature there as its digest (sha1WithRSAEncryption as SHA-1, md5WithRSAEncryption as MD5; measured
   on 2026-12-17 with OpenSSL 3.0.22). The check is omega-nucleo-comune's `weak_token_signature` (rule 5 of its "A check
   by openssl", same author), copied unmodified into `omega_cra_evol/_nucleo/` (noted on 2026-12-19, with the
   code: the rule above does not change; only the words of the detail for a SignerInfo that is not read do);
   **`signer_certificate_absent`** (0.13.0, 18/11/2026) — the signature was not evaluated: openssl stopped at the lookup
   of the signer certificate ("signer certificate not found") AND the certificate the SignerInfo's `sid` names (RFC 5652
   §5.3: issuerAndSerialNumber, the issuer compared as in step 8 and the serial number as an integer; or
   subjectKeyIdentifier, against the certificate's subjectKeyIdentifier extension, as OpenSSL looks it up) is neither
   among the token's certificates nor among the pinned ones. Both must hold. The absence is never presumed: a
   certificate, a pin, the `sid`, a Name or a `certificates` field this package does not read (BER, another
   CertificateChoices, a string that does not decode) keeps `signature_invalid`, and so does a token openssl cannot
   parse (ETSI EN 319 102-1 V1.4.1 (2024-06) §5.3.4: the format check comes before the identification of the signing
   certificate). The function returns `False` (the record is not attested, and does not count), and the log entry has
   `"ok": null` (not evaluated) instead of `false`: ETSI EN 319 102-1 V1.4.1 §5.2.3.3, when the signing certificate
   cannot be identified the result is INDETERMINATE / NO_SIGNING_CERTIFICATE_FOUND, not a signature that fails. The
   remedy is to pin the TSA certificate itself (a token requested with `certReq` FALSE carries none, RFC 3161 §2.4.1).
   Until 0.13.0 such a token was `signature_invalid`. The rule is cryptovalid-opencore's SPEC §11 step 6 (v0.11,
   18/11/2026, same author), ported;
8. `not_issued_by_pinned_tsa` — the token is not established under the pinned certificates. From 0.15.0 the check is
   made with all of them and, when it fails and more than one is pinned, with each alone (and the signer certificate,
   when that is pinned too): the order of the pins does not decide, and every check uses pinned certificates only. Pins
   that hold any other PEM block are checked once, as openssl reads them: a `TRUSTED CERTIFICATE` block can carry a
   refusal (`openssl x509 -addreject`), which must not be lost. So are pins of which openssl cannot load a block
   (`openssl verify` exits 1 on them), or in which a `-----BEGIN` line does not start its line: each alone is tried only
   when openssl reads the pins as those certificates and nothing else, and the order of pins checked once can still decide. No
   link of the chain may be signed with MD5 or SHA-1 (`-auth_level 1`, with OpenSSL 3.0 or later: 1.1.1 accepts SHA-1 at
   that level, measured on 2026-12-11 with 1.1.1w, so `ts -verify` also gets `-propquery ""`, an option 1.1.1 does not
   know, and there the check is not run).
   **Every key of the path is admitted** (0.17.0, 25/12/2026). openssl gets only the certificates, of the token and of the
   pins, whose key rule 6 of omega-nucleo-comune's "A check by openssl" (v0.11.0, copied unmodified into
   `omega_cra_evol/_nucleo/`) admits on the day of "The day" below, and the signer certificate's key must be admitted too:
   RSA of 3000 bits or more, of 1900 to 2999 bits before 2029-01-01, of 1024 to 1899 bits before 2019-10-01, each with a public
   exponent over 2^16 and under 2^256 (ETSI TS 119 312 §6.2.2.1; `weak_key`: of the 148 roots of a Debian store, three RSA keys of
   2048 bits are refused for their exponent, 3 or 43147, measured on 2026-12-26); ECDSA on P-256,
   P-384, P-521 or brainpoolP256r1, P384r1, P512r1; Ed25519 and Ed448 with a point of the subgroup of order L; ML-DSA;
   SLH-DSA of 192 and 256 bits; no RSA key that fails the tests of NIST SP 800-89 §5.3.3. The sources and the reasons are in that rule.
   Of more than 8 pinned certificates, only those a path of this token can hold are judged and given to openssl: those whose
   subject is the name of a certificate of the token, or of its issuer, and so on up through the pins, the pins as openssl reads
   them. No other can be on a path, so no answer changes; with none, the first 8 are given, for openssl to refuse. The pins are
   taken whole when they hold a `TRUSTED CERTIFICATE` block, when openssl cannot load them or when a name is not read. To
   judge an RSA modulus of 4096 bits takes tenths of a second: on 2026-12-25, with the 148 certificates of a Debian store
   pinned beside the TSA's root, the first check of a process took 17.9 s.
   The field `certificates` of a token is under no signature, so the token's signature still holds without the ones left out. A
   certificate left out that is not on the path changes nothing; a path that needs one is refused, and the detail names the
   reasons (`weak_key`, `not_read`, `eddsa_point`, `rsa_key`) and the day. Pins that hold a `TRUSTED CERTIFICATE` block and a
   certificate left out are refused: a subset could drop a refusal. `-auth_level` stays 1 because the keys are already judged:
   level 2 refuses RSA of 1900 to 2047 bits and takes secp256k1. Measured on 2026-12-25 with OpenSSL 3.0.22: until 0.16.0 a
   token was attested with an RSA key of 1024 bits, a key on secp256k1 or one on P-224 as its signer's, an intermediate's or the
   pinned root's, and under a pinned Ed25519 key of small order, under which anyone signs.
   **Every path of the token is tried** (0.17.0, 25/12/2026). openssl builds the chain on the first untrusted certificate that has
   the issuer's name and does not go back: with two certificates of one intermediate, one of them under a root that is not
   pinned, a valid token was refused in one order of the two (measured on 2026-12-25 on 0.16.0, both forms of `sid`). When the
   check below fails with every certificate of the token, it is made again on each path up from the signer certificate through
   the token's certificates, that path alone given as untrusted, the shortest first: a certificate is on it when its name is
   the issuer's and its key verifies the one below (`openssl verify -partial_chain`, at `genTime`). At most 32 certificates of
   the token are looked at and 256 runs of openssl made; past them the refusal stands. The rules of the check do not change, and the
   pins stay the only certificates trusted.
   A system policy that allows SHA-1 (Red Hat's `update-crypto-policies`) prevails for SHA-1, not for MD5. The signature of a pinned certificate on which
   the chain ends is no link. openssl goes up through the certificates the token carries before it stops at a pinned
   TSA certificate: a pinned TSA certificate signed with MD5 or SHA-1 ends the chain only when the token does not
   carry its issuer, and is refused when it does (measured on 2026-12-10, both forms of `sid`). How depends on how
   its SignerInfo names the signer (`sid`, RFC 5652 §5.3; both forms are allowed):
   - **issuerAndSerialNumber**, each signing-certificate attribute listing one ESSCertID: `openssl ts -verify` against
     the pinned certificates (`-auth_level 1`, `-partial_chain`, the pinned certificates also as `-untrusted`, validity at `genTime` with
     `-attime`) does not answer `Verification: OK`. A token whose signed attributes cannot be read here takes this route.
   - **issuerAndSerialNumber, a signing-certificate attribute listing more than one ESSCertID** (0.13.0, 18/11/2026):
     the checks (a) to (c) of the next form, on the signer certificate of step 7. OpenSSL's `ts -verify` asks every
     ESSCertID of the list to identify a certificate of the chain it built (`OSSL_ESS_check_signing_certs`, OpenSSL 3.0
     and master); RFC 2634 §5.4 and RFC 5035 do not ask that (rule below). With a pinned CA below the last certificate
     listed, `-partial_chain` ends the chain at the pin, and a valid token was refused ("ess cert id not found").
     Measured on 18/11/2026 with OpenSSL 3.0.22 by cryptovalid-opencore (`CVO_SECTIGO`, its SPEC §11 step 7 v0.11): the
     Sectigo token of its vectors, whose signingCertificate lists its signer (Sectigo Public Time Stamping Signer R37),
     the CA R41 and the Root R46, is refused with R41 pinned by the command of 0.12.0 (`ts -verify -token_in -CAfile P
     -untrusted P -partial_chain -attime`), although `openssl verify -partial_chain` establishes the signer under R41.
   - **subjectKeyIdentifier** (from 0.13.0): openssl's TS code reads the token as PKCS #7, whose SignerInfo has only the
     first form, and refuses this one with an ASN.1 error, so 0.12.0 refused a valid token of this form. The checks
     `ts -verify` makes are made one by one, as cryptovalid-opencore's SPEC §11 step 7 makes them (v0.11, same
     author): the token has exactly one SignerInfo, with signed attributes; (a) a signed attribute signingCertificate
     (RFC 2634 §5.4, SHA-1) or signingCertificateV2 (RFC 5035; its `hashAlgorithm`, SHA-256 when absent, with no
     parameter or a NULL one), at least one present, each present once with exactly one value, `{certs, policies
     OPTIONAL}`. RFC 2634 §5.4, rewritten by RFC 5035 as §5.4.1 (ESSCertIDv2) and §5.4.2 (ESSCertID) with the same words
     (both Proposed Standards, neither obsoleted; read on rfc-editor.org on 18/11/2026 by cryptovalid-opencore): "The
     first certificate identified in the sequence of certificate identifiers MUST be the certificate used to verify the
     signature. [...] If the hash of the certificate does not match the certificate used to verify the signature, the
     signature MUST be considered invalid"; "If more than one certificate is present in the sequence of ESSCertIDs, the
     certificates after the first one limit the set of certificates that are used during validation. Certificates can
     be either attribute certificates (limiting authorizations) or public key certificates (limiting path validation)";
     "If only the signing certificate is present in the sequence, there are no restrictions on the set of certificates
     used in validating the signature"; for a public key certificate the issuerSerial's issuer "MUST contain only the
     issuer name from the certificate encoded in the directoryName choice of GeneralNames" (RFC 5035 §4). Applied here:
     the list is not empty; the first ESSCertID's `certHash` is the hash of the signer certificate and its
     `issuerSerial`, when present, is exactly one directoryName equal to the certificate's issuer and the certificate's
     serial number (compared as integers). This package's reading where the RFCs do not say how the later ESSCertIDs
     limit the path (cryptovalid-opencore's, v0.11): every ESSCertID, the later ones too, is `{certHash, issuerSerial
     OPTIONAL}` (ESSCertIDv2 `{hashAlgorithm OPTIONAL, certHash, issuerSerial OPTIONAL}`, the algorithm one of SHA-1,
     SHA-224, SHA-256, SHA-384, SHA-512, SHA3-256, SHA3-384, SHA3-512), `certHash` of that algorithm's length,
     `issuerSerial` of the shape above, and no two with the same algorithm and `certHash` (a certificate listed twice;
     OpenSSL refuses the signer listed again too, "ess cert id wrong order"); a later ESSCertID whose hash is the hash
     of a certificate of the token or a pinned one and whose `issuerSerial` does not name that certificate is refused;
     with more than one ESSCertID, the token's certificates that (c) may use to build the path are those some later
     ESSCertID identifies by its hash (with both attributes listing more than one, those both identify); the pinned
     certificates are the trust anchors the verifier chose and stay usable; a later ESSCertID that identifies no
     certificate here (an attribute certificate, a certificate the token does not carry) adds none and is not an
     error. With one ESSCertID the path is not limited. Until 0.13.0 more than one ESSCertID was "not evaluated here"
     and refused in this form; OpenSSL accepts a path through a certificate the list leaves out (it asks the opposite
     inclusion), which this package refuses; (b) the TSTInfo `tsa` field, when present: one
     GeneralName, a directoryName equal to the signer's subject, or equal to one of the names of the signer's
     subjectAltName (a directoryName compared as a name, another type with the same type and the same bytes, as
     OpenSSL's `GENERAL_NAME_cmp`); (c) `openssl verify -auth_level 1 -propquery "" -purpose timestampsign -partial_chain -attime <genTime>
     -CAfile <pinned> -no-CApath -no-CAstore -untrusted <pinned and the token's certificates (a) allows> <signer
     certificate>`
     exits 0: the extended key usage timeStamping as OpenSSL's purpose reads it, the chain to a pinned certificate with
     OpenSSL's chain building (a pinned leaf does not end it: the CA the token carries above it is checked too), the
     validity at `genTime`, and no certificate of the system store (`SSL_CERT_DIR`, the default directory or store)
     taking part. Two names are equal as OpenSSL's `X509_NAME_cmp` compares them: each attribute value of a string type
     (UTF8String, PrintableString, IA5String, VisibleString, T61String read as Latin-1, BMPString, UniversalString) is
     turned into UTF-8, white space at both ends removed, each run of white space made one space, ASCII letters
     lowercased; values of other types are compared as encoded; the same RDNs in the same order, each RDN the same
     attributes in any order.

   **The day** (0.17.0). The digest of the token's signature (step 7) and the keys of its path (step 8) are judged on the day of
   the check, UTC. When only the day refuses a record (a digest or a key admitted on an earlier day), the record is judged
   again on the day of a proof of existence: the token of the next record stamps every record before it (§2), so when the next
   record is itself attested, on its own day, the UTC day of its `genTime` is that proof (ETSI EN 319 102-1 V1.4.1 clause
   5.2.8.4.1). The last record has none. So a seal on a TSA with an RSA key of 2048 bits needs a renewal made before
   2029-01-01 (`cra seal --renew`) to be attested after that day; until 0.16.0 no day was looked at.

   openssl is the first `openssl` of an absolute folder of PATH (0.15.0): the current folder, an empty or a relative
   PATH entry are never searched, and with none there the check is not run.

   An openssl that rejects one of these options, in either form, as unknown (before 3.0, or not OpenSSL) did not run the
   check: `TimeAnchorNotRun`, no verdict (`ts -verify` too from 0.15.0). From 0.15.0 neither did, in steps 7 and 8, an
   openssl that cannot load its configuration or (exit 126 or 127, not on Windows) a library, and one that ends without
   the words of its verdict: `ts -verify` without `Verification: OK` or `Verification: FAILED`, `verify` and
   `cms -verify` with exit 0 and no word of acceptance.

9. `token_sha3_mismatch` — `token_sha3` is absent or not the SHA3-256 hex of the `token_b64` string.

The function returns `True` only when all nine pass. The pinned certificates are checked before any record: each
PEM block or DER item must have the shape of an X.509 certificate (RFC 5280 §4.1: a SEQUENCE of two SEQUENCEs and a BIT
STRING), and a path must be a readable regular file; otherwise `ValueError` and no function is made (a pin openssl
cannot load would refuse every token as `signature_invalid`). openssl absent, or present and not able to run, ended by a
crash (a signal; on Windows an exit code from 0xC0000000 up) or not answering, is not a refusal: the function raises `TimeAnchorNotRun` (an `OSError`), and no verdict is
given. `verify` reports `temporal_trust: "verified"` only when the function accepted every record (unchanged).

## 6. Compatibility

Nothing changes for a verifier that injects no function: `temporal_trust` stays `ASSUMED …` as before, and every other
check of a seal is unchanged. A seal written by 0.9.0–0.11.1 with `rfc3161` tokens is refused by §5 at step 3 with
`digest_only_binding`; before this version no function of this package could say anything about it. The format name
`CRA-LTA-1` does not change: a reader of 0.11.1 reads a record with `anchor` as before (the field is one more signed
own field).

## 7. Not covered

Revocation of the TSA certificate (no CRL or OCSP is fetched); the TSA's `accuracy`; trusted lists; renewal of the
TSA's own trust after its certificate expires (a later record of the chain, made before that, is the renewal). The
verifier reads `genTime`; it does not compare it with a clock.

An openssl that reads its configuration, and whose configuration leaves it without the algorithms of the token (no default
provider), answers with a refusal: a valid token is then `signature_invalid`, not a check not run (measured on 2026-12-11
with OpenSSL 3.0.22 and `OPENSSL_CONF` activating the base provider alone).

Qualified electronic time stamps: under Commission Implementing Regulation (EU) 2025/1929 (OJ L, 30.9.2025, in force
from 20 October 2025; Annex, adaptation of ETSI EN 319 422 clause 9.1, "Regulation compliance statement"), a token the
TSA declares a qualified electronic time stamp contains one qcStatements extension (RFC 3739 §3.2.6), not critical,
with one statement `esi4-qtstStatement-1`; whether the TSA holds the qualified status is read on the EU trusted lists.
This verifier reads neither: it never reports a token as qualified, and a token with that statement is checked as any
other (read on CELLAR on 17/11/2026, sha256 of the Official Journal XHTML `835e781cf749d866…`).

## 8. Amendment of 17/11/2026 (0.13.0)

Written before the code. §5 step 8 gains the subjectKeyIdentifier form; step 7 names the signer certificate step 8
reads. A record whose token names its signer by issuerAndSerialNumber is checked exactly as in 0.12.0. A record whose
token names it by subjectKeyIdentifier was always refused by 0.12.0 (`not_issued_by_pinned_tsa`, the ASN.1 error of
`ts -verify`); from 0.13.0 it is accepted when (a), (b) and (c) pass. This changes verdicts, hence a minor version. The
format, the anchor name `cra-lta-time-anchor/1` and the closed list of reasons do not change.

## 9. Amendment of 18/11/2026 (0.13.0)

Written before the code, from two measurements of that day: cryptovalid-opencore's (the same port of its §11 steps 6
and 7, same author) and an external review of 0.12.0, re-measured. Norms read on 18/11/2026: RFC 2634 (updated by RFC
5035), RFC 5035, RFC 3161 (updated by RFC 5816) and RFC 5816 are Proposed Standards that no RFC obsoletes
(rfc-editor.org, `rfcNNNN.json`); the latest version of ETSI EN 319 102-1 in ETSI's deliver directory is V1.4.1
(`01.04.01_60`).

- §3: `genTime` is the authority; the order of two anchored records compares the exact values of their `genTime`, and
  the time an attested record reports is the `genTime` string. Changes verdicts in one direction only: a renewal
  earlier than the record before it by less than the double's spacing is refused.
- §5 step 7: `signer_certificate_absent`, a new member of the closed list of reasons (`REASONS`), logged with `"ok":
  null`. The function still returns `False` for it; only the reason changes (it was `signature_invalid`).
- §5 step 8: an issuerAndSerialNumber token whose signing-certificate attribute lists more than one ESSCertID is checked
  by (a)–(c) and no longer by `ts -verify`; a subjectKeyIdentifier token with such a list is no longer refused for it.
  Changes verdicts in both directions: a token refused by 0.12.0 with a pin below the last listed certificate (the
  Sectigo case) is accepted; a token whose path goes through a certificate of the token that the list leaves out, which
  `ts -verify` accepted, is refused.

The format and the anchor name `cra-lta-time-anchor/1` do not change. A record accepted by 0.12.0 and refused here, or
the reverse, is one of the cases above.

## 10. `cra verify-seal` (0.13.0, written before the code)

Until 0.12.0 a seal was verified only when it was made (`cra seal`) or through the Python API
(`LongTermEvidence.verify`, `make_timestamp_trust_fn`): `cra verify` has no layer for it, so whoever holds the ledger
years later had no command. Measured on 18/11/2026: a seal over a real DigiCert token was made and nothing in the CLI
could check it again.

`cra verify-seal --ledger <ledger> [--pack-sha3 <hex>] [--tsa-cert <PEM> …] [--sealer-pubkey <hex> …] [--at <instant>]`
reads the ledger once and records nothing.

1. The hash chain of the ledger and the content binding of its records are verified first (as `cra verify` does for
   the ledger it is given); a ledger that does not verify is exit 1 with the failures and no seal is evaluated.
2. The seals are the `cra_longterm_seal` records, grouped by the digest they seal (`lte.evidence_digest`). For each
   digest the seal evaluated is the **last** record of that digest in the ledger (a renewal is recorded as a new
   record holding the whole chain); the earlier ones are counted (`records_in_ledger`). With `--pack-sha3` only that
   digest is evaluated, and its absence is exit 1 (`no seal of this digest in the ledger`). A ledger with no seal at
   all is exit 1 (`no seal in this ledger`). A `lte` that is not the shape `LongTermEvidence.from_dict` reads is a
   reason of that seal, never a traceback.
3. Each chain is verified as §5 says, at the instant `--at` (default: now; an instant with a zone): signatures,
   order, the algorithm policy (NIST IR 8547 dates), and — with `--tsa-cert` — every record's time against the pinned
   TSA certificates (`temporal_trust: verified` only then; the log of §5's reasons is printed per record). Without
   `--tsa-cert` the times are **not** verified and the output says so (`temporal_trust` starts with `ASSUMED`), as
   `cra seal` does. `--sealer-pubkey` pins the key of the first record (who sealed): without it the output says
   `sealer: not pinned`.
4. `anchored_pack`: whether the digest is the `anchored_pack_sha3` of a `cra_pack_anchor` record of the same ledger.
   Reported; a seal of a digest the ledger does not anchor (made with `external_digest`) is not a failure.
5. Exit 0 only if the ledger verifies, at least one seal was evaluated and every evaluated chain is `ok`; with
   `--tsa-cert`, a record whose time is not attested makes its chain not `ok` (§5). Exit 1 otherwise. Exit 74 when the
   time anchor could not be run here (`TimeAnchorNotRun`: no usable openssl): "not checked", never a refusal — unless a
   seal fails on what does not need openssl (signatures, the sealer pin, order, algorithm policy, a record with no
   RFC 3161 token under `--tsa-cert`): that is exit 1, as with openssl. The note a renewal chain gets when its times
   are not verified ("rests on UNVERIFIED timestamps") is what "not checked" already says, not such a failure: a
   renewed chain whose tokens could not be checked here is exit 74. Exit 2:
   usage (a `--tsa-cert` that is not a PEM certificate, a `--sealer-pubkey` that is not 64 lower-case hex characters, or 4098 for a composite key since 0.15.0). Since 0.15.0
   exit 74 also when all that is missing is the library that checks a signature (`spec/SEAL_ALGORITHMS.md` §5).

Not done: `cra verify <pack>` still has no seal layer (its layers and exit codes are a published contract; the seal is
checked by this command, with the same ledger).

## 11. Amendment of 25/12/2026 (0.17.0)

§5 step 8 judges every key of the TSA's path, step 7 the day of the digest, "The day" says which day. A record attested
until 0.16.0 is refused (`not_issued_by_pinned_tsa`) when its path needs a key the rule does not admit, or
(`signature_invalid`) when its token is signed over SHA-512/224 or SHA3-224; from 2029-01-01 also RSA below 3000 bits
and SHA-224, unless a renewal made before proves the record existed. In the other direction, a valid token that carries
a second certificate of an intermediate is attested in either order (§5 step 8). No reason is added to the closed list;
the format and the anchor name `cra-lta-time-anchor/1` do not change.

## 12. Amendment of 29/12/2026 (0.18.0)

`token_b64` has one spelling: standard alphabet, padding, and zero in the unused bits of the last character (RFC 4648 §3.5, which leaves a decoder free to refuse the rest).
Up to 0.17.0 `cra seal --token-b64` took a token with other unused bits and recorded it so. **Writing:** refused, nothing is recorded.
**Reading:** a seal already written so keeps its verdict (SUPPORT.md: evidence already written keeps verifying), and the result of
`verify` lists it in `token_b64_not_canonical`: the bytes of the token are the same, and the text is under the seal's own signature and under `token_sha3`, so a token respelled *after* the
seal was refused before and is refused now.
