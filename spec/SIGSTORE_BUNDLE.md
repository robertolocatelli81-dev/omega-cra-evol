# An Art. 14 attestation as a Sigstore bundle

Version 1. Written before the code (29/12/2026); normative for omega-cra-evol from 0.18.0. Source: `protos/sigstore_bundle.proto` of
sigstore/protobuf-specs, last changed by commit `134d5731b58b95e0cef9fc13831b6b8768182bf5` (15/01/2025), sha256
`bf8d01cc4a52f8485f5eb795f499396f2e05cc4e0e45d131375b4c780b190792`, read on main on 29/12/2026; media type `application/vnd.dev.sigstore.bundle.v0.3+json`.

`cra attest --format sigstore-bundle` writes the same DSSE envelope (spec/art14-filing) inside a Sigstore bundle, the file cosign 3 reads with `--bundle`.
The default stays the bare envelope, `--format dsse`.

## 1. No public log

An entry in a public transparency log cannot be taken back, and tells the world that this manufacturer signed something about an exploited
vulnerability, before the CSIRT decides on disclosure. **No log is contacted, by default or by option**: this tool has no code that does it. The bundle has no `tlogEntries`, and whoever
verifies it with cosign says so (`--insecure-ignore-tlog=true`): cosign then proves who signed, not when.

## 2. Writing

```jsonc
{
  "mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
  "verificationMaterial": {"publicKey": {"hint": "<base64 of the SHA-256 of the DER SubjectPublicKeyInfo>"}},
  "dsseEnvelope": {"payload": "…", "payloadType": "application/vnd.in-toto+json", "signatures": [{"sig": "…"}]}
}
```

- `hint` is the value cosign 3.1.7 writes for the same key.
- The signature has **no `keyid`**: cosign 3.1.7 refuses a bundle whose signature has one ("accepted signatures do not match threshold, Found: 0"; measured on 29/12/2026
  with the signer id, with the hint, and with its hexadecimal form as `keyid`). A verifier without a keyid tries every key of its trust store (v0.1 §5).
- The signature is Ed25519 of RFC 8032 over the DSSE PAE, as in the bare envelope.
- **A declared difference from the text of the format.** `sigstore_bundle.proto` says that, when the verification material has a key hint and the content is a DSSE
  envelope, "the key hints MUST be exactly the same in the verification material and in the DSSE envelope". cosign 3.1.7 itself writes a hint and no `keyid`
  (measured on 29/12/2026 with `cosign attest-blob --key`) and refuses a bundle that has both: this tool writes what cosign writes and reads.

```
cosign verify-blob-attestation --key pub.pem --bundle notice.sigstore.json --insecure-ignore-tlog=true --type <TypeURI> DROP
```

## 3. Reading

`cra verify-attestation` recognises a JSON object without `payload` that has `mediaType`, `verificationMaterial` or `dsseEnvelope` as a bundle, and reads it closed:

| rule | refused with |
|---|---|
| `mediaType` is the one of §2 or `application/vnd.dev.sigstore.bundle+json;version=0.3` | `bundle_media_type` |
| the keys are `mediaType`, `verificationMaterial`, `dsseEnvelope`; in `verificationMaterial` `publicKey`, `tlogEntries`, `timestampVerificationData`; in `publicKey` `hint`; the names are those of the JSON form (`dsse_envelope` is not) | `bundle_unknown_key` |
| each of the three top keys is there, each value of its JSON type | `bundle_malformed` |
| the content is a DSSE envelope, not a `messageSignature` | `bundle_content` |
| the key material is `publicKey`: a certificate (`certificate`, `x509CertificateChain`: keyless signing) says who signed through Fulcio, which is not evaluated here | `bundle_certificate` |
| exactly one signature (the bundle format admits no other number) | `bundle_signatures` |
| a `keyid`, when the signature has one, equals the hint, when there is one (the format asks for it) | `bundle_hint` |

The format says that clients must also be able to read the media types of its versions 0.1 and 0.2. This reader does not: those ask for the proof or the promise of a public log, which is not evaluated here.

`payload` and `sig` carry their padding whatever the version of the predicate, else `base64`.

Then everything is as for a bare envelope. `tlogEntries` and `timestampVerificationData`, when present and not empty, are **not evaluated** and the receipt says so
(`bundle.not_evaluated`): the verdict is about the signature of a trusted key, and nothing is said of a log or of a time. The hint, and a `keyid` equal to it, choose no key: every key of the trust store is tried, and the hint is shown.
The hint is not authenticated (the format calls it so) and is **not compared with the key that verified**: a bundle signed by one trusted key may carry the hint of any other key, or any text
(cosign 3.1.7 answers `Verified OK` for it too). Who signed is `trusted_by`, never `bundle.hint`.

**A bundle that cosign signs with an Ed25519 key is not read here.** cosign 3.1.7 signs it with Ed25519ph (the prehashed variant of RFC 8032), which is another algorithm:
`signature_failed`. Measured on 29/12/2026: OpenSSL 4.1.1 verifies such a signature with `instance:Ed25519ph` and not with `instance:Ed25519`, and
`cosign verify-blob-attestation --key` of the same version refuses it too.
