# The inputs a result rests on (`inputs`, format `cra-inputs/1`) — version 0.19.0 (2026-12-31)

Status: normative for the Python command `cra` from 0.19.0. Written before the code (31/12/2026).

Origin, measured on 31/12/2026 on 0.18.0, every command with every file and feed it reads: of 47 pairs (command, input), keys aside, the SHA-256
of the bytes was in the outcome on stdout or in the ledger record for 8: the document of `cra sbom` (two formats), of `cra vex`, of `cra vuln --vex`
and of `cra bsi-fields`, the two documents of an import, the evidence of `cra verify-attestation`. Two runs of `cra verify` under two trust stores
that both hold the signer's key printed the same receipt; two runs of `cra vuln --source cisa_kev` on two catalogues printed and recorded the same;
`--allow-overdue` turned exit 1 into exit 0 with no trace in the outcome nor in the record. (A record names its drop file by SHA3-256, and `prev_hash`
binds the ledger before it: that was there, and stays.)

## 1. Where it is

- **In the outcome on stdout**: one more top-level member, `inputs`, in the JSON object of every command that reads a file, a feed or a public key
  given as an argument: `sbom`, `vuln`, `vex`, `notice`, `check-notice`, `submission`, `import`, `bsi-fields`, `pack`, `sign`, `seal`,
  `verify-seal`, `attest`, `verify-attestation`, `verify`, `feeds`; on a refusal that prints an outcome too. `keygen`, `schema` and
  `obligations` read none and do not have it. A refusal that prints only a line on stderr has no outcome, so no `inputs`.
- **In the ledger record** the command writes, of the kinds `cra_sbom`, `cra_vuln`, `cra_srp_notice` and `cra_longterm_seal`: the same member, without
  the ledger itself (`prev_hash` binds the entries before). `record_sha3` and the chain cover it. A `cra_srp_submission` record does not have it: its
  keys are closed (`spec/SRP_SUBMISSION.md` §2) and it names its drop file by `drop_sha3`. Nor does `cra_pack_anchor`.

Evidence packs, signature sidecars, signed tips, drop files and attestations do not change. The functions of the Python API return and record what
they did: the member is of the command.

## 2. The form (closed)

```
"inputs": {"format": "cra-inputs/1", "tool": "omega-cra-evol", "tool_version": "0.19.0",
           "read":  [ <row>, … ],
           "flags": [ "--allow-overdue", … ]}
```

These five keys, all present; another key is not of this format. `read` is in the order of the first reading, no row twice. A row is one of:

| row | keys | what it says |
|---|---|---|
| bytes | `input`, `sha256`, `size_bytes`; and only when they apply `distribution`, `partial`, `changed` | the SHA-256 (64 lower-case hex) and the number of the bytes the result was computed from: of what was read, never of a second reading made for the receipt |
| public key | `input`, `public_key` | the public key (64 lower-case hex for Ed25519, 4098 for the composite key of `spec/SEAL_ALGORITHMS.md`): of the private key the option gave, or the pinned key given as the argument, when it is the key of what was read |
| withheld | `input`, `withheld`: `"secret"` | a file that holds a secret was read; nothing derived from its bytes is written |
| withheld | `input`, `withheld`: `"unmatched"` | a pinned key (`--log-pubkey`, `--sealer-pubkey`) was given and is not the key of the signed tip that verified, or of the first signer of a seal read. It is not repeated: a private seed given in its place has the same form. Two runs that differ only in such a key are not told apart |

- `input` says which input, never its path: the option as it is written (`--from-cyclonedx`, `--trust-store`…), the name of the argument for one
  without an option (`pack`, `drop`, `file`, `sbom`, `envelope`), or for a file the command finds by itself `ledger_file` (the ledger named by the
  pack, whatever its name), `pack_signature` (`<pack>.sig.json`), `signed_tip` (`<ledger>.tip.json`), `source_document` (`<ledger>.sources/`); `cisa_kev`, `enisa_euvd`
  and `osv` are the answers of those services. A repeated option has one row for each file (one for two files with the same bytes). For `--evidence KIND FILE TOKEN`: `--evidence` and
  `--evidence TOKEN`. The closed lists are `INPUTS` and `FLAGS` of `omega_cra_evol.inputs`.
- `tool_version`: 1 to 64 of the characters `0-9 A-Z a-z . + ! -`.
- `distribution`: with `--installed`, the normalised name of the installed package whose metadata was read (1 to 255 characters, none a space, a
  control character, `/` or `\`); `sha256` is then of the text as Python reads
  it, in UTF-8 with LF line ends (the file's own when it has no CR). One that is not installed has no row: the record names it.
- `partial`: `true` on a ledger that was not read to its end (a line that does not parse, for instance): digest and size are of the first
  `size_bytes` bytes, the only ones read.
- `changed`: `true` on a row whose file had been read before in the same run with other bytes: someone wrote it in between. Both rows are there. What
  the command itself appended to its ledger is not a change.
- `flags`: the options without a value that were given, sorted: they are decisions of who ran the command (`--allow-overdue`,
  `--allow-nonconformant`, `--assert-source`, `--strict`…), taken on the command line and in no file.

The row of the ledger is its state when the command read it, before its own record; a `size_bytes` of 0 is a ledger that did not exist or was empty.
A file that could not be opened, or was refused unread (not a regular file, above the bound), has no row: the outcome says why.

## 3. What is not there

- **No path, file name, host or user name.** The digest of a file whose content can be guessed confirms a guess: the notice fields given to
  `--fields` are in the drop file anyway, and a trust store holds public keys.
- **Nothing of a file given as a secret.** A key file (`--key`, `--tip-key`, `--seal-key`) is named by its public key only; the AWS credentials by
  `withheld`. If the same bytes, or their beginning (a key file given as the ledger too is read up to its first line), are also read as another
  input, that row is `withheld` too. A secret given only in the place of another input (a seed file as `--trust-store`) is to the program a file
  like any other: its row has its digest.
- **The files of the package** (schemas, licence list, glossaries): `tool_version` names them; `schema_check` in the outcome says whether the optional
  schema validator was there. The AWS variables of the environment, and the `openssl` program and libraries a check ran with, are not named.
- **The cache beside the ledger** (`<ledger>.append-state.json`): a command that appends reads it, and uses it only when the bytes of the ledger,
  which the row names, say the same.
- **Values of options** other than the pinned keys that matched: the outcome or the record repeats those that decide, as before.
- `inputs` is a statement of the program that ran, not a proof: who can write the receipt can write another. In a ledger record it is as
  protected as the rest of the record.

## 4. Reading it

`omega_cra_evol.inputs.check_inputs(value)` returns why a value is not of this format, `[]` when it is. The verifiers (Python, JavaScript, Go, Rust)
do not judge the member: they recompute `record_sha3` over it, as over every key of a record, and their verdicts do not depend on it. Records and
receipts of 0.18.0 and earlier do not have it: they are read, and verified, as before; absent means "not said".

To compare a file with a row: `sha256sum FILE`; for a `partial` row, `head -c <size_bytes> FILE | sha256sum`.
