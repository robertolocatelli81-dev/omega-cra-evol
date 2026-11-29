# Security policy

Report a vulnerability in this repository privately — through GitHub's "Report a vulnerability" (Security tab →
Advisories), or to the author (roberto.locatelli.81@gmail.com) — with the
commit hash and a reproducer. This is non-commercial open source maintained by one person: reports are answered
and fixed as soon as possible, with no SLA or fixed deadline; fixed versions are tagged and listed in CHANGELOG.md
with the reporter's credit if wanted. This project keeps its own SBOM and vulnerability-handling evidence with itself — the same
discipline it asks of its users: each release carries its own SBOM, ledger and KMS-signed evidence pack among its
release assets; `examples/self_evidence/` is the worked example of the same, made by version 0.4.0 (see
`examples/README.md`).

Scope: the code in this repository. Out of scope: the ENISA Single Reporting Platform, OSV.dev, CISA KEV and the
EUVD, which are third-party services this tool only reads.

## The owner name in older source archives

The source archives (`.tar.gz`) of some releases were built on the author's machine and record the name of the
local account as the owner of every file in their tar headers (`uname` and `gname`). They hold no key, token or
password; of the machine they record that name, the numeric ids 1000 and the times of the files. The files inside
are those of the tag plus the metadata the build adds. They stay as they were published:
replacing them would change hashes that users may have pinned, and PyPI does not allow a published file to be
replaced. Counted on 29 November 2026 by reading the tar headers of every `.tar.gz` attached to a GitHub release
and of every sdist on PyPI:

- GitHub releases: 0.1.0, 0.1.1, 0.2.0, 0.3.0, 0.3.1, 0.3.2, 0.3.3, 0.4.0, 0.5.0, 0.5.1, 0.6.0, 0.7.0, 0.7.1, 0.8.0, 0.9.0, 0.10.0, 0.11.0, 0.11.1.
- PyPI: 0.10.0, 0.11.0, 0.11.1.

Wheels are zip files and carry no owner name. From 0.12.0 the source archive has empty owner names.
