# SPDX-License-Identifier: AGPL-3.0-or-later
"""A `timestamp_trust_fn` for LongTermEvidence.verify that can refuse (spec/TIME_ANCHOR.md §5, cra-lta-time-anchor/1).

Until this module the package shipped none: `verify` without one says `temporal_trust: ASSUMED`, and the package's own
tests injected `lambda r: True`, under which a record whose "token" is the string `not base64!` was verified. This
function checks, for each record, that its RFC 3161 token stamps that record (the evidence digest, every previous record
and the record's own fields), that the record's time is the token's genTime, that the token's signature verifies, and
that the TSA is one the verifier pins (openssl `cms -verify` and `ts -verify`, as cryptovalid-opencore's SPEC §11 does
for its tokens; for a signer named by subjectKeyIdentifier, which `ts -verify` cannot read, the same checks one by one
and `openssl verify`, spec §5 step 8 as amended for 0.13.0). Proposed by Athena's review of 15/11/2026 (its prototype
p5_timestamp_trust.py), rewritten here.

It returns a bool (the interface of longterm.verify); the closed reason of each answer is appended to `fn.log`. An
openssl that is absent or cannot run is not a refusal: TimeAnchorNotRun is raised and no verdict is given."""
from __future__ import annotations

# The names other code may import from this module (provisional tier of API.md). tests/test_api_surface keeps the list.
__all__ = ["REASONS", "TimeAnchorNotRun", "check_file_token", "make_timestamp_trust_fn"]

import base64
import binascii
import hashlib
import itertools
import os
import re
import shutil
import subprocess  # nosec B404 - openssl only, fixed arguments, no shell
from datetime import datetime, timezone
from typing import Any, Callable, Dict, Iterator, List, Optional, Sequence, Tuple, Union

from ._nucleo.files import private_tmpdir
from ._nucleo.openssl import (LOOSE, admitted_certificates, path_key_problem, token_with_admitted_certificates,
                              weak_token_signature)
from ._nucleo.programs import which_absolute
from .kms import _SECRET_ENV
from .longterm import ANCHOR, LongTermEvidence, _canon
from .rfc3161_token import (OID_SHA256, OID_SHA3_256, TokenRefused, _children, _oid, decode_token, gen_time_seconds,
                            rfc3161_tstinfo, timestamp_token_der)

REASONS = ("record_not_in_chain", "ts_source_not_rfc3161", "digest_only_binding", "anchor_unknown", "unknown_field",
           "token_missing", "token_not_base64", "token_malformed", "imprint_mismatch", "t_not_gen_time",
           "signature_invalid", "not_issued_by_pinned_tsa", "token_sha3_mismatch",
           "signer_certificate_absent")   # spec §5 step 7, 0.13.0 (18/11/2026): not evaluated, logged with "ok": None
# spec/TIME_ANCHOR.md §2, §5 step 3: the fields an anchored record may carry (closed: anything else is refused)
_RECORD_FIELDS = frozenset(("alg", "anchor", "ephemeral_key", "hash", "pub", "rehash", "sig", "t", "token_b64", "token_sha3",
                           "ts_source"))
_HASH_NAMES = {OID_SHA256: "sha256", OID_SHA3_256: "sha3-256"}


class TimeAnchorNotRun(OSError):
    """openssl absent, not startable, ended by a signal, or not answering: the check did not run (not a refusal)."""


def _pins_pem(tsa_certs: Sequence[Union[str, bytes]]) -> bytes:
    """The pinned certificates as one PEM bundle; PEM or DER, given as paths or bytes. ValueError if none is usable."""
    if isinstance(tsa_certs, (str, bytes, bytearray)) or not isinstance(tsa_certs, (list, tuple)) or not tsa_certs:
        raise ValueError("tsa_certs: a non-empty list of TSA certificates (paths or PEM/DER bytes)")
    out = b""
    for c in tsa_certs:
        if isinstance(c, str):
            if not os.path.isfile(c):
                raise ValueError(f"tsa_certs: {c!r} is not a readable file")
            try:
                from .ledger import read_regular       # decided on the open descriptor: a swap after isfile() is refused
                c = read_regular(c)
            except OSError as e:   # NEMESIS 15/11/2026: an unreadable file was a PermissionError (a traceback in cra seal)
                raise ValueError(f"tsa_certs: cannot read {c!r}: {e.strerror or e}") from None
        if not isinstance(c, (bytes, bytearray)) or not c:
            raise ValueError("tsa_certs: an entry is neither a path nor certificate bytes")
        c = bytes(c)
        if b"-----BEGIN CERTIFICATE-----" in c:
            blocks = c.split(b"-----BEGIN CERTIFICATE-----")[1:]
            if not all(_is_certificate_der(_pem_block_der(bl)) for bl in blocks):
                raise ValueError("tsa_certs: a PEM block is not a certificate")
            out += c if c.endswith(b"\n") else c + b"\n"
        elif _is_certificate_der(c):
            b64 = base64.b64encode(c)
            out += b"-----BEGIN CERTIFICATE-----\n" + b"\n".join(b64[i:i + 64] for i in range(0, len(b64), 64)) + \
                b"\n-----END CERTIFICATE-----\n"
        else:
            raise ValueError("tsa_certs: an entry is not a PEM or DER certificate")
    return out


def _pem_block_der(block: bytes) -> bytes:
    """The DER of one PEM certificate block (the bytes after its BEGIN line), or b"" if it does not decode strictly."""
    if b"-----END CERTIFICATE-----" not in block:
        return b""
    try:
        return base64.b64decode(b"".join(block.split(b"-----END CERTIFICATE-----", 1)[0].split()), validate=True)
    except (binascii.Error, ValueError):
        return b""


def _is_certificate_der(der: bytes) -> bool:
    """RFC 5280 §4.1 shape: SEQUENCE { SEQUENCE, SEQUENCE, BIT STRING } filling the bytes exactly (a shape check; openssl
    reads the certificate). NEMESIS 15/11/2026: a pin that only began with 0x30 was accepted, openssl could not load it,
    and every token was refused as `signature_invalid` (a fault of the pin reported as a fault of the token)."""
    def tlv(i):
        if i + 2 > len(der):
            return None
        tag, n, j = der[i], der[i + 1], i + 2
        if n & 0x80:
            k = n & 0x7F
            if k == 0 or k > 4 or j + k > len(der):
                return None
            n, j = int.from_bytes(der[j:j + k], "big"), j + k
        return (tag, j, j + n) if j + n <= len(der) else None
    top = tlv(0)
    if top is None or top[0] != 0x30 or top[2] != len(der):
        return False
    i, tags = top[1], []
    while i < top[2]:
        el = tlv(i)
        if el is None:
            return False
        tags.append(el[0])
        i = el[2]
    return tags == [0x30, 0x30, 0x03]


def _openssl_exe() -> Optional[str]:
    """openssl from PATH, never from the current folder: omega-nucleo-comune's `which_absolute` (copied in
    _nucleo/). On Windows shutil.which looks in the current folder before PATH, and on every system an empty or relative
    PATH entry is the current folder: an openssl placed where a check runs would be the one that answers it. None when
    there is none on an absolute folder of PATH."""
    return which_absolute("openssl")


def _openssl(args: List[str], timeout: float) -> subprocess.CompletedProcess:
    exe = _openssl_exe()
    if not exe:
        raise TimeAnchorNotRun("openssl absent: the token's signature and TSA cannot be checked here")
    if os.name == "nt" and exe.lower().endswith((".bat", ".cmd")):
        # as omega-nucleo-comune's run_program: Windows hands a batch file to cmd.exe, which reads the arguments (paths
        # of the temporary folder among them) by the rules of a shell
        raise TimeAnchorNotRun(f"openssl is a batch file here ({exe}): not run")
    try:
        # openssl gets the environment without the variables of a secret this package reads (0.13.2)
        env = {k: v for k, v in os.environ.items() if k.upper() not in _SECRET_ENV}
        p = subprocess.run([exe] + args, capture_output=True, timeout=timeout, env=env)  # nosec B603 - fixed args, no shell
    except subprocess.TimeoutExpired:
        raise TimeAnchorNotRun(f"openssl did not answer within {timeout} s") from None
    except OSError as e:
        raise TimeAnchorNotRun(f"cannot run openssl here: {e}") from None
    if p.returncode < 0 or (os.name == "nt" and p.returncode >= 0xC0000000):   # on Windows a crash is an NTSTATUS exit code
        raise TimeAnchorNotRun(f"openssl ended by a crash ({p.returncode})")
    why = _no_verdict(args, p.returncode, p.stdout, p.stderr)
    if why is not None:
        raise TimeAnchorNotRun(f"openssl gave no verdict here: {why}")
    return p


# the first words on stderr of a usage error (a token's own text can only come later), after a warning of LibreSSL or of the loader
_USAGE = re.compile(rb"(?:(?:WARNING: can't open config file|ERROR: ld\.so): [^\n]*\n)*"
                    rb"(?:(?:[a-z0-9]+: )?(?:(?:Option )?[Uu]nknown option|Unrecognized flag)\b|usage:)")


def _no_verdict(args: List[str], rc: int, out: Optional[bytes], err: Optional[bytes]) -> Optional[str]:
    """spec/TIME_ANCHOR.md §5: why an openssl that ended with an exit code checked nothing, or None when it answered. Exit 0 is no acceptance
    without the words: LibreSSL 4.4.1 with OPENSSL_CONF on the configuration of OpenSSL 3 does nothing and exits 0 for
    every command (omega-nucleo-comune, since its 0.3.0, rule "A check by openssl")."""
    out, err = ((x.encode("utf-8", "replace") if isinstance(x, str) else x or b"").replace(b"\r\n", b"\n") for x in (out, err))
    if err.startswith(b"Error configuring OpenSSL"):
        return "it did not read its configuration"
    if os.name != "nt" and rc in (126, 127):
        return f"it did not start (exit {rc})"
    if rc != 0 and _USAGE.match(err):
        return f"this openssl does not know an option of `{args[0]}` (OpenSSL 3.0 or later is needed)"
    if args[0] == "ts" and "-verify" in args:
        answered = re.search(rb"^Verification: (?:OK|FAILED)\b", out + b"\n" + err, re.M)
    elif rc == 0 and args[0] == "verify":
        answered = re.search(rb": OK$", out, re.M)
    elif rc == 0 and args[0] == "cms" and "-verify" in args:
        answered = b"erification successful" in err
    else:
        return None
    return None if answered else f"`{args[0]}` ended (exit {rc}) without saying so"


# ── spec/TIME_ANCHOR.md §5 step 8, a signer named by subjectKeyIdentifier (0.13.0). Ported from cryptovalid-opencore's
# cryptovalid_tsa.py (SPEC §11 step 7, v0.10, same author, AGPL-3.0-or-later), on this package's DER reader.
_OID_SIGNING_CERTIFICATE = "1.2.840.113549.1.9.16.2.12"      # RFC 2634 §5.4, ESSCertID with SHA-1
_OID_SIGNING_CERTIFICATE_V2 = "1.2.840.113549.1.9.16.2.47"   # RFC 5035, ESSCertIDv2
_OID_SUBJECT_ALT_NAME = "2.5.29.17"
_ESS_HASHES = {"1.3.14.3.2.26": "sha1", "2.16.840.1.101.3.4.2.4": "sha224", "2.16.840.1.101.3.4.2.1": "sha256",
               "2.16.840.1.101.3.4.2.2": "sha384", "2.16.840.1.101.3.4.2.3": "sha512",
               "2.16.840.1.101.3.4.2.8": "sha3_256", "2.16.840.1.101.3.4.2.9": "sha3_384",
               "2.16.840.1.101.3.4.2.10": "sha3_512"}


def _items(buf: bytes) -> List[tuple]:
    """every DER element of `buf`, in order: [(tag, value)] (TokenRefused unless they fill it exactly)"""
    return [(t, bytes(buf[a:b])) for t, a, b in _children(buf, 0, len(buf))]


def _one(buf: bytes, tag: int) -> bytes:
    it = _items(buf)
    if len(it) != 1 or it[0][0] != tag:
        raise TokenRefused(f"expected one element of tag 0x{tag:02x}")
    return it[0][1]


def _tlv(tag: int, v: bytes) -> bytes:
    n = len(v)
    ln = bytes([n]) if n < 0x80 else bytes([0x80 | ((n.bit_length() + 7) // 8)]) + n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([tag]) + ln + v


def _oid_of(v: bytes) -> str:
    """an OBJECT IDENTIFIER's value; an arc not in minimal form (a leading 0x80) is refused"""
    if any(b == 0x80 and (i == 0 or not v[i - 1] & 0x80) for i, b in enumerate(v)):
        raise TokenRefused("OBJECT IDENTIFIER arc not in minimal form")
    b = _tlv(0x06, v)
    return _oid(b, (0x06, len(b) - len(v), len(b)))


# OpenSSL's canonical form of a Name (crypto/x509/x_name.c x509_name_canon, asn1_string_canon): what X509_NAME_cmp
# compares, and what `openssl ts -verify` uses for the tsa field and the ESS issuerSerial (spec §5 step 8)
_CANON_STRING = {0x0C: "utf-8", 0x13: "latin-1", 0x14: "latin-1", 0x16: "latin-1", 0x1A: "latin-1",
                 0x1E: "utf-16-be", 0x1C: "utf-32-be"}
_C_SPACE = b" \t\n\v\f\r"


def _canon_value(tag: int, value: bytes) -> tuple:
    """a string type: UTF-8, white space trimmed and runs made one space, ASCII letters lowercased; other types as encoded"""
    enc = _CANON_STRING.get(tag)
    if enc is None:
        return ("raw", tag, value)
    b = value.decode(enc).encode("utf-8")                 # ValueError when not decodable: the names are not equal
    b = b.strip(_C_SPACE)
    out, i = bytearray(), 0
    while i < len(b):
        c = b[i]
        if c >= 0x80:
            out.append(c)
            i += 1
        elif c in _C_SPACE:
            out.append(0x20)
            while i < len(b) and b[i] in _C_SPACE:
                i += 1
        else:
            out.append(c + 32 if 0x41 <= c <= 0x5A else c)
            i += 1
    return ("str", bytes(out))


def _name_canon(name_tlv: bytes) -> tuple:
    """the canonical form of a DER Name (SEQUENCE OF RDN): RDNs in order, each a sorted tuple of (OID, value)"""
    rdns = []
    for t, rdn in _items(_one(name_tlv, 0x30)):
        if t != 0x31:
            raise TokenRefused("Name: an RDN is not a SET")
        attrs = []
        for t2, atv in _items(rdn):
            a = _items(atv)
            if t2 != 0x30 or len(a) != 2 or a[0][0] != 0x06:
                raise TokenRefused("Name: AttributeTypeAndValue")
            attrs.append((a[0][1], _canon_value(a[1][0], a[1][1])))
        rdns.append(tuple(sorted(attrs, key=repr)))
    return tuple(rdns)


def _names_equal(a_tlv: bytes, b_tlv: bytes) -> bool:
    try:
        return _name_canon(a_tlv) == _name_canon(b_tlv)
    except (TokenRefused, ValueError):
        return False


def _general_names_equal(a: tuple, b: tuple) -> bool:
    """GENERAL_NAME_cmp: the same type; a directoryName compared as a Name, any other type by its bytes"""
    if a[0] != b[0]:
        return False
    return _names_equal(a[1], b[1]) if a[0] == 0xA4 else a[1] == b[1]


def _signed_data(token_der: bytes) -> List[tuple]:
    ci = _items(_one(token_der, 0x30))
    if len(ci) != 2 or ci[1][0] != 0xA0:
        raise TokenRefused("not a ContentInfo with [0] content")
    return _items(_one(ci[1][1], 0x30))


def _signer_infos(token_der: bytes) -> List[tuple]:
    """the SignerInfos of the token's SignedData (signerInfos is its last element, a SET)"""
    sd = _signed_data(token_der)
    if sd[-1][0] != 0x31:
        raise TokenRefused("SignedData: signerInfos is not a SET")
    return _items(sd[-1][1])


def _check_day() -> str:
    """the day of the check, "YYYY-MM-DD" in UTC (spec §5, "The day")"""
    return datetime.now(timezone.utc).strftime("%Y-%m-%d")


def _reply_of(token_der: bytes) -> bytes:
    """the token inside a TimeStampResp of status granted (RFC 3161 §2.4.2), the form omega-nucleo-comune's rules read"""
    return _tlv(0x30, _tlv(0x30, b"\x02\x01\x00") + bytes(token_der))


def _weak_signer_digest(token_der: bytes, at: Optional[str] = None) -> Optional[str]:
    """spec §5 step 7 (0.15.0): why the token's own signature is not taken on the day `at` (the day of the check when
    None), or None. The rule is omega-nucleo-comune's `weak_token_signature` (rule 5, copied unmodified in _nucleo/): a
    SignerInfo whose digestAlgorithm is not one of its SIGNER_DIGESTS (MD2, MD4, MD5 and SHA-1 are named), is not admitted
    on that day (0.17.0), or is not read, is a reason. An empty token would make a reply without a token, which the rule
    leaves to its status: it is a reason here"""
    why = (weak_token_signature(_reply_of(token_der), at=at or _check_day()) if token_der
           else "the token's SignerInfo is not read")
    return None if why is None else why + ": not taken since 0.15.0"


FEW_PINS = 8


def _pins_read(path: str, timeout: float) -> List[bytes]:
    """the certificates (DER) openssl reads in a PEM file; none when it cannot load one of its blocks"""
    p = _openssl(["crl2pkcs7", "-nocrl", "-certfile", path, "-outform", "DER"], timeout)
    return _token_certificates(p.stdout or b"") if p.returncode == 0 else []


def _names(der: bytes) -> Tuple[Any, Any]:
    """(issuer, subject) of a certificate, as _names_equal compares them"""
    tbs = _items(_items(_one(der, 0x30))[0][1])
    k = 1 if tbs[0][0] == 0xA0 else 0
    return _name_canon(_tlv(0x30, tbs[k + 2][1])), _name_canon(_tlv(0x30, tbs[k + 4][1]))


def _near_pins(pins: bytes, below: List[bytes], path: str, timeout: float) -> bytes:
    """spec §5 step 8 (0.17.0): of more than FEW_PINS pins, those a chain up from the certificates `below` can hold, by
    their names. `path`: a file that holds `pins`"""
    if pins.count(b"-----BEGIN") <= FEW_PINS or b"-----BEGIN TRUSTED" in pins:
        return pins
    ders = _pins_read(path, timeout)
    try:
        names = [_names(c) for c in ders]
        wanted = [n for c in below for n in _names(c)]
    except (TokenRefused, IndexError, ValueError):
        return pins
    for name in wanted:      # grows while it is read
        wanted += [issuer for issuer, subject in names if subject == name and issuer not in wanted]
    return b"".join(_pem(c) for c in [c for c, (_, subject) in zip(ders, names) if subject in wanted] or ders[:FEW_PINS]) or pins


def _admitted_pins(pins: bytes, day: str, path: str, timeout: float) -> Tuple[bytes, List[str]]:
    """spec §5 step 8 (0.17.0), rule 6 of omega-nucleo-comune: the pinned certificates whose key is admitted on `day`, and the
    reasons of the others. `pins` as given when every key is admitted; b"" when nothing can be given in a filtered form.
    `path`: a file that holds `pins`"""
    if not admitted_certificates(pins, at=day)[1]:
        return pins, []
    # the certificates are those openssl reads in the file, and none when it cannot load one of its blocks: the core reads
    # no file that holds another block
    ders = _pins_read(path, timeout)
    if not ders:
        return b"", ["not_read"]
    bad = [path_key_problem([c], at=day) for c in ders]
    left = [b[0] for b in bad if b]
    if not left:
        return pins, []
    # a TRUSTED CERTIFICATE can carry a refusal (openssl x509 -addreject): a subset would drop it
    good = [] if b"-----BEGIN TRUSTED CERTIFICATE-----" in pins else [c for c, b in zip(ders, bad) if not b]
    return b"".join(_pem(c) for c in good), left


def _signer_named_by_key_id(token_der: bytes) -> bool:
    """spec §5 step 8: the SignerInfo's sid is [0] subjectKeyIdentifier (RFC 5652 §5.3), not issuerAndSerialNumber"""
    try:
        sis = _signer_infos(token_der)
        return any(_items(v)[1][0] == 0x80 for t, v in sis if t == 0x30)
    except (TokenRefused, IndexError):
        return False


def _token_certificates(token_der: bytes) -> List[bytes]:
    """the DER of each certificate in the SignedData `[0] certificates` of the token"""
    try:
        return [_tlv(t, v) for tag, val in _signed_data(token_der)[3:] if tag == 0xA0 for t, v in _items(val) if t == 0x30]
    except (TokenRefused, IndexError):
        return []


def _without_certificates(token_der: bytes) -> bytes:
    """the token with no `[0] certificates` in its SignedData: the field is under no signature (RFC 5652 §5.1)"""
    oid = _items(_one(token_der, 0x30))[0]
    sd = b"".join(_tlv(t, v) for i, (t, v) in enumerate(_signed_data(token_der)) if t != 0xA0 or i < 3)
    return _tlv(0x30, _tlv(*oid) + _tlv(0xA0, _tlv(0x30, sd)))


def _policies_shape(el: tuple) -> bool:
    """ESS `policies` (RFC 2634 §5.4.1): SEQUENCE OF PolicyInformation, each a SEQUENCE that starts with an OID"""
    if el[0] != 0x30:
        return False
    for t, v in _items(el[1]):
        pi = _items(v)
        if t != 0x30 or not pi or pi[0][0] != 0x06:
            return False
    return True


def _pem(der: bytes) -> bytes:
    return b"-----BEGIN CERTIFICATE-----\n" + base64.encodebytes(der) + b"-----END CERTIFICATE-----\n"


def _pem_ders(pem: bytes) -> List[bytes]:
    return [_pem_block_der(bl) for bl in pem.split(b"-----BEGIN CERTIFICATE-----")[1:]]


def _issuer_serial(der: bytes) -> tuple:
    """(issuer Name TLV, serial number as an integer) of a DER certificate"""
    tbs = _items(_items(_one(der, 0x30))[0][1])
    k = 1 if tbs[0][0] == 0xA0 else 0
    if tbs[k][0] != 0x02 or tbs[k + 2][0] != 0x30:
        raise TokenRefused("certificate serialNumber or issuer not read")
    return _tlv(0x30, tbs[k + 2][1]), int.from_bytes(tbs[k][1], "big", signed=True)


def _ess_names(isr: tuple, der: bytes) -> bool:
    issuer, serial = _issuer_serial(der)
    return _names_equal(isr[0], issuer) and isr[1] == serial


def _ess_cert_ids(o: str, certs: bytes) -> Union[str, List[tuple]]:
    """the ESSCertID(v2)s of one attribute, closed: [(hash algorithm, certHash, (issuer Name TLV, serial) or None)], or why
    not (spec §5 step 8 (a), 0.13.0: RFC 2634 §5.4, RFC 5035 §3; ported from cryptovalid-opencore SPEC §11 step 7 v0.11)"""
    ids = _items(certs)
    if not ids:
        return f"ESS attribute {o}: no ESSCertID"
    out: List[tuple] = []
    for n, (t, v) in enumerate(ids, 1):
        if t != 0x30:
            return f"ESS attribute {o}: ESSCertID {n} is not a SEQUENCE"
        cid = _items(v)
        alg: Optional[str] = "sha1"
        if o == _OID_SIGNING_CERTIFICATE_V2:
            alg = "sha256"
            if cid and cid[0][0] == 0x30:
                ai = _items(cid[0][1])
                alg = _ESS_HASHES.get(_oid_of(ai[0][1])) if ai and ai[0][0] == 0x06 else None
                if alg is None or not (len(ai) == 1 or (len(ai) == 2 and ai[1] == (0x05, b""))):
                    return f"ESSCertIDv2 {n}: hash algorithm not known"
                cid = cid[1:]
        if not cid or cid[0][0] != 0x04 or len(cid) > 2 or (len(cid) == 2 and cid[1][0] != 0x30):
            return f"ESSCertID {n}: not {{certHash, issuerSerial?}}"
        if len(cid[0][1]) != hashlib.new(alg).digest_size:
            return f"ESSCertID {n}: certHash is not {alg}-long"
        isr = None
        if len(cid) == 2:
            iss = _items(cid[1][1])
            names = _items(_one(_tlv(0x30, iss[0][1]), 0x30)) if iss and iss[0][0] == 0x30 else None
            if not (len(iss) == 2 and iss[1][0] == 0x02 and names is not None and len(names) == 1
                    and names[0][0] == 0xA4):
                return f"ESSCertID {n}: issuerSerial is not {{one directoryName, serialNumber}}"
            isr = (names[0][1], int.from_bytes(iss[1][1], "big", signed=True))
        if any(alg == a and cid[0][1] == h for a, h, _ in out):   # closed: a certificate listed twice is refused
            return f"ESSCertID {n}: the same certificate hash as an earlier ESSCertID"
        out.append((alg, cid[0][1], isr))
    return out


def _ess_lists_more_than_one(token_der: bytes) -> bool:
    """spec §5 step 8 (0.13.0): a signingCertificate(V2) attribute of the SignerInfo lists more than one ESSCertID.
    Anything not read here answers False (the route of `ts -verify`)."""
    try:
        sis = _signer_infos(token_der)
        si = _items(sis[0][1])
        for t, av in _items(si[3][1]) if si[3][0] == 0xA0 else []:
            a = _items(av) if t == 0x30 else []
            if len(a) != 2 or a[0][0] != 0x06 or a[1][0] != 0x31:
                continue
            if _oid_of(a[0][1]) not in (_OID_SIGNING_CERTIFICATE, _OID_SIGNING_CERTIFICATE_V2):
                continue
            for t2, v in _items(a[1][1]):
                sc = _items(v) if t2 == 0x30 else []
                if sc and sc[0][0] == 0x30 and len(_items(sc[0][1])) > 1:
                    return True
        return False
    except (TokenRefused, IndexError, ValueError):
        return False


_SIGNER_NOT_FOUND = b"signer certificate not found"   # OpenSSL CMS_R_SIGNER_CERTIFICATE_NOT_FOUND (CMS_verify)


def _signer_certificate_absent(token_der: bytes, pins_pem: bytes) -> bool:
    """spec §5 step 7 (0.13.0): True only when every certificate of the token and every pinned one was read and none is
    the one the SignerInfo's sid names (issuerAndSerialNumber: issuer as X509_NAME_cmp, serial as an integer;
    subjectKeyIdentifier: the certificate's subjectKeyIdentifier extension). Anything not read answers False: the
    absence is never presumed. Ported from cryptovalid-opencore SPEC §11 step 6 (v0.11)."""
    try:
        sis = _signer_infos(token_der)
        if len(sis) != 1 or sis[0][0] != 0x30:
            return False
        sid = _items(sis[0][1])[1]
        certs: List[bytes] = []
        for tag, val in _signed_data(token_der)[3:-1]:
            if tag == 0xA0:
                for t, v in _items(val):
                    if t != 0x30:                      # another CertificateChoices: not read here
                        return False
                    certs.append(_tlv(t, v))
        pinned = _pem_ders(pins_pem)
        if pins_pem.count(b"-----BEGIN") != len(pinned) or not all(pinned):
            return False
        certs += pinned
        if sid[0] == 0x30:
            ias = _items(sid[1])
            if len(ias) != 2 or ias[0][0] != 0x30 or ias[1][0] != 0x02:
                return False
            want_issuer = _name_canon(_tlv(0x30, ias[0][1]))   # raises on a Name not read: absence not presumed
            want_serial = int.from_bytes(ias[1][1], "big", signed=True)
        elif sid[0] == 0x80:
            want_ski = sid[1]
        else:
            return False
        for der in certs:
            cert = _items(_one(der, 0x30))
            tbs = _items(cert[0][1])
            k = 1 if tbs[0][0] == 0xA0 else 0
            if tbs[k][0] != 0x02 or tbs[k + 2][0] != 0x30 or tbs[k + 5][0] != 0x30:
                return False
            if sid[0] == 0x30:
                if _name_canon(_tlv(0x30, tbs[k + 2][1])) == want_issuer and \
                        int.from_bytes(tbs[k][1], "big", signed=True) == want_serial:
                    return False
                continue
            for t, v in tbs[k + 6:]:
                if t != 0xA3:
                    continue
                for et, ev in _items(_one(v, 0x30)):
                    ext = _items(ev) if et == 0x30 else []
                    if not ext or ext[0][0] != 0x06:
                        return False
                    if _oid_of(ext[0][1]) == "2.5.29.14" and ext[-1][0] == 0x04 and _one(ext[-1][1], 0x04) == want_ski:
                        return False
        return True
    except (TokenRefused, IndexError, ValueError):
        return False


def _key_id_anchor(token_der: bytes, signer_der: bytes, pins_pem: bytes, at: int, tmp: str,
                   timeout: float = 30.0, usable: Optional[List[bytes]] = None) -> Optional[str]:
    """spec §5 step 8 for a signer named by subjectKeyIdentifier, and (0.13.0) for any signer whose signing-certificate
    attribute lists more than one ESSCertID: None when the token is established under the pinned certificates, else why
    not. One SignerInfo with signed attributes; (a) ESS signing-certificate attribute(s): the first ESSCertID is the
    signer certificate, the ones after it limit the token's certificates the path may use, (b) the
    `tsa` field, (c) openssl verify with the timestampsign purpose, the chain to a pinned certificate and the validity
    at genTime, no system store. `usable` (0.17.0): the certificates of the token (c) may use (None: all of them)."""
    try:
        sis = _signer_infos(token_der)
        if len(sis) != 1 or sis[0][0] != 0x30:
            return f"{len(sis)} SignerInfos (exactly one is evaluated here)"
        si = _items(sis[0][1])
        if len(si) < 4 or si[3][0] != 0xA0:
            return "the SignerInfo has no signed attributes"
        sd = _signed_data(token_der)
        eci = _items(sd[2][1])
        tst = _items(_one(_one(eci[1][1], 0x04), 0x30))
        cert = _items(_one(signer_der, 0x30))
        tbs = _items(cert[0][1])
        k = 1 if tbs[0][0] == 0xA0 else 0
        subject = _tlv(0x30, tbs[k + 4][1])
        san: List[bytes] = []
        for tag, v in tbs[k + 6:]:
            if tag == 0xA3:
                for _t, ev in _items(_one(v, 0x30)):
                    e = _items(ev)
                    if _oid_of(e[0][1]) == _OID_SUBJECT_ALT_NAME:
                        san = [_tlv(gt, gv) for gt, gv in _items(_one(e[-1][1], 0x30))]
        # (a) ESS
        attrs: Dict[str, List[bytes]] = {}
        for t, av in _items(si[3][1]):   # Attribute ::= SEQUENCE { attrType OID, attrValues SET }, nothing else
            a = _items(av)
            if t != 0x30 or len(a) != 2 or a[0][0] != 0x06 or a[1][0] != 0x31:
                return "a signed attribute is not {attrType, attrValues SET}"
            attrs.setdefault(_oid_of(a[0][1]), []).append(a[1][1])
        found = [o for o in (_OID_SIGNING_CERTIFICATE, _OID_SIGNING_CERTIFICATE_V2) if o in attrs]
        if not found:
            return "no signingCertificate or signingCertificateV2 attribute (ESS)"
        token_certs = _token_certificates(token_der)
        pool = token_certs + _pem_ders(pins_pem)
        allowed: Optional[set] = None   # None: no attribute limits the path (one ESSCertID each)
        for o in found:
            vals = attrs[o]
            if len(vals) != 1 or len(_items(vals[0])) != 1:
                return f"ESS attribute {o}: not exactly one value"
            sc = _items(_one(vals[0], 0x30))   # SigningCertificate(V2) ::= SEQUENCE { certs SEQUENCE OF, policies OPTIONAL }
            if not 1 <= len(sc) <= 2 or sc[0][0] != 0x30 or (len(sc) == 2 and not _policies_shape(sc[1])):
                return f"ESS attribute {o}: not {{certs, policies?}}"
            ids = _ess_cert_ids(o, sc[0][1])
            if isinstance(ids, str):
                return ids
            alg, h, isr = ids[0]            # RFC 2634 §5.4, RFC 5035 §3: the first is the signer certificate
            if h != hashlib.new(alg, signer_der).digest():
                return "ESS certHash is not the hash of the signer certificate"
            if isr is not None and not _ess_names(isr, signer_der):
                return "ESS issuerSerial does not name the signer certificate's issuer and serial number"
            if len(ids) > 1:                # the ones after it "limit the set of certificates" (spec §5 step 8, 0.13.0)
                ok = {signer_der}
                for n, (alg, h, isr) in enumerate(ids[1:], 2):
                    for c in pool:
                        if hashlib.new(alg, c).digest() == h:
                            if isr is not None and not _ess_names(isr, c):
                                return f"ESSCertID {n}: issuerSerial does not name the certificate whose hash it carries"
                            ok.add(c)
                allowed = ok if allowed is None else allowed & ok
        # (b) the tsa field
        tsa = [v for tag, v in tst[5:] if tag == 0xA0]
        if tsa:   # ts_check_signer_name: the subject (a directoryName), then each name of the subjectAltName
            gn = _items(tsa[0])
            if len(gn) != 1 or not (_general_names_equal(gn[0], (0xA4, subject))
                                    or any(_general_names_equal(gn[0], _items(n)[0]) for n in san)):
                return "the TSTInfo tsa field names neither the signer's subject nor one of its subjectAltName"
    except (TokenRefused, IndexError, ValueError) as e:
        return f"signer certificate or attributes not read: {e}"[:160]
    # (c) chain, purpose, validity at genTime: the OpenSSL chain building of ts -verify, no system store
    sp, cp, up = (os.path.join(tmp, n) for n in ("ski_signer.pem", "ski_pinned.pem", "ski_untrusted.pem"))
    for path, data in ((sp, _pem(signer_der)), (cp, pins_pem),
                       (up, pins_pem + b"".join(_pem(c) for c in token_certs if (allowed is None or c in allowed)
                                                  and (usable is None or c in usable)))):
        with open(path, "wb") as f:
            f.write(data)
    p = _openssl(["verify", *LOOSE, "-purpose", "timestampsign", "-partial_chain", "-attime", str(at), "-CAfile", cp,
                  "-no-CApath", "-no-CAstore", "-untrusted", up, sp], timeout)
    err = (p.stderr or b"") + (p.stdout or b"")
    if p.returncode != 0:
        return (err.decode("utf-8", "replace").strip() or "openssl verify refused the signer certificate")[-200:]
    return None


SEARCH_CERTIFICATES, SEARCH_CALLS = 32, 256   # spec §5 step 8: of one search for another path


def _certifies(issuer: bytes, subject: bytes, at: int, tmp: str, timeout: float) -> bool:
    """`issuer` has the name `subject` (both DER) gives to its issuer, and its key verifies it at `at`, by openssl"""
    ip, sp = os.path.join(tmp, "link_issuer.pem"), os.path.join(tmp, "link_subject.pem")
    for path, der in ((ip, issuer), (sp, subject)):
        with open(path, "wb") as f:
            f.write(_pem(der))
    return _openssl(["verify", *LOOSE, "-partial_chain", "-trusted", ip, "-no-CApath", "-no-CAstore", "-attime", str(at), sp],
                    timeout).returncode == 0


def _paths_up(cert: bytes, pool: Sequence[bytes], at: int, tmp: str, timeout: float, each: int) -> Iterator[List[bytes]]:
    """spec §5 step 8 (0.17.0): the paths up from `cert` through the certificates of the token, the shortest first. Nothing is
    trusted here: the caller makes its whole check on each, `each` runs of openssl. None after SEARCH_CALLS runs"""
    pool = [c for c in dict.fromkeys(pool) if c != cert][:SEARCH_CERTIFICATES]
    issuers: Dict[bytes, List[bytes]] = {}
    calls, paths = 0, [[]]   # type: int, List[List[bytes]]
    for path in paths:       # grows while it is read
        calls += each
        if calls > SEARCH_CALLS:
            return
        yield path
        top = path[-1] if path else cert
        if top not in issuers:
            named = [c for c in pool if c != top and _issued_by_name(c, top)]
            calls += len(named)
            if calls > SEARCH_CALLS:
                return
            issuers[top] = [c for c in named if _certifies(c, top, at, tmp, timeout)]
        paths += [path + [c] for c in issuers[top] if c not in path]


def _issued_by_name(issuer: bytes, subject: bytes) -> bool:
    try:
        tbs = _items(_items(_one(issuer, 0x30))[0][1])
        return _names_equal(_issuer_serial(subject)[0], _tlv(0x30, tbs[(1 if tbs[0][0] == 0xA0 else 0) + 4][1]))
    except (TokenRefused, IndexError):
        return False


def _pin_sets(pins: bytes, signer_der: bytes, loads: Callable[[], bool] = lambda: True) -> Iterator[bytes]:
    """spec §5 step 8 (0.15.0): the pinned certificates, then each one alone (with the signer certificate, when that is
    pinned: the token may not carry it). openssl builds the chain on one certificate of the issuer's name and goes no
    further when another key of that name signed, and which one it takes is not the order given on every system; a chain
    ends at one pinned certificate, and no set holds one the caller did not pin"""
    yield pins
    ders = _pem_ders(pins)
    # only when openssl reads the pins as these certificates and nothing else: a TRUSTED CERTIFICATE block can reject one
    # (x509 -addreject), and alone none would; a BEGIN line that does not start its line is no block for openssl; and a
    # block it cannot load (`loads`) makes it refuse the whole file
    if len(ders) > 1 and pins.count(b"-----BEGIN") == len(ders) == len(
            re.findall(rb"(?m)^-----BEGIN CERTIFICATE-----[ \t\r]*$", pins)) and loads():
        for c in ders:
            yield _pem(c) + (_pem(signer_der) if signer_der in ders and signer_der != c else b"")


def make_timestamp_trust_fn(lte: LongTermEvidence, tsa_certs: Sequence[Union[str, bytes]],
                            timeout: float = 30.0) -> Callable[[Dict[str, Any]], bool]:
    """spec/TIME_ANCHOR.md §5: the function `lte.verify(..., timestamp_trust_fn=...)` calls on each record of `lte`.
    `tsa_certs`: the TSA certificate(s) the verifier pins (the TSA's certificate or a CA above it)."""
    pins = _pins_pem(tsa_certs)
    log: List[Dict[str, Any]] = []
    proofs: Dict[Tuple[str, str], List[str]] = {}

    def check(rec: Dict[str, Any], day: str, log: List[Dict[str, Any]]) -> bool:
        """steps 1 to 9 on `day`"""
        def no(reason: str, detail: Optional[str] = None) -> bool:
            log.append({"ok": False, "reason": reason, "detail": detail})
            return False
        i = next((k for k, r in enumerate(lte.records) if r is rec), None)
        if i is None:
            return no("record_not_in_chain")
        if rec.get("ts_source") != "rfc3161":
            return no("ts_source_not_rfc3161", str(rec.get("ts_source")))
        if "anchor" not in rec:
            return no("digest_only_binding", "sealed before spec/TIME_ANCHOR.md: the token stamps the evidence digest only")
        if rec.get("anchor") != ANCHOR:
            return no("anchor_unknown", str(rec.get("anchor"))[:80])
        extra = [k for k in rec if k not in _RECORD_FIELDS]
        if extra:   # NEMESIS 15/11/2026: a signed field the token does not stamp was accepted with the record "verified"
            return no("unknown_field", repr(extra)[:200])
        tok = rec.get("token_b64")
        if not isinstance(tok, str) or not tok:
            return no("token_missing")
        try:
            raw = base64.b64decode(tok.encode("ascii"), validate=True)
        except (binascii.Error, ValueError, UnicodeEncodeError):
            return no("token_not_base64")
        try:
            alg_oid, hashed, gen = rfc3161_tstinfo(raw)
            der = timestamp_token_der(raw)
        except (TokenRefused, IndexError, ValueError) as e:
            return no("token_malformed", str(e)[:200])
        name = _HASH_NAMES.get(alg_oid)
        if name is None or hashed != lte.anchor_imprint_bytes(i, rec, name):
            return no("imprint_mismatch", f"{alg_oid}: {hashed.hex()[:64]}")
        t = rec.get("t")
        try:   # §3: the string longterm.py writes, repr(float(...)); float() alone took " 1.0\n", "+1.0", "1_0.0", "10"
            same_time = isinstance(t, str) and t == repr(gen_time_seconds(gen))
        except ValueError:
            same_time = False
        if not same_time:
            return no("t_not_gen_time", f"t {rec.get('t')!r}, genTime {gen}")
        d = private_tmpdir("cra-tsa-")   # of its owner alone on Windows too (0.17.0)
        try:
            tp, cp = os.path.join(d, "token.der"), os.path.join(d, "pins.pem")
            with open(tp, "wb") as f:
                f.write(der)
            with open(cp, "wb") as f:
                f.write(pins)
            sp = os.path.join(d, "signer.pem")
            p = _openssl(["cms", "-verify", "-noverify", "-inform", "DER", "-in", tp, "-binary", "-certfile", cp,
                          "-signer", sp, "-out", os.devnull], timeout)
            if p.returncode != 0:
                err = p.stderr or b""
                # §5 step 7 (0.13.0): not evaluated when openssl stopped at the signer lookup AND the sid names no
                # certificate read here (a token openssl cannot parse stays signature_invalid: ETSI EN 319 102-1 §5.3.4)
                if _SIGNER_NOT_FOUND in err and _signer_certificate_absent(der, pins):
                    log.append({"ok": None, "reason": "signer_certificate_absent",
                                "detail": "signature not evaluated: the certificate the SignerInfo names is neither in the "
                                          "token nor pinned (pin the TSA certificate; ETSI EN 319 102-1 §5.2.3.3)"})
                    return False
                return no("signature_invalid", err.decode("utf-8", "replace").strip()[-200:])
            weak = _weak_signer_digest(der, day)   # §5 step 7 (0.15.0): a signature openssl verified, not made over SHA-2 or SHA-3
            if weak is not None:
                return no("signature_invalid", weak)
            at = int(gen_time_seconds(gen))
            # §5 step 8: subjectKeyIdentifier, which openssl ts cannot read; more than one ESSCertID (0.13.0), where
            # openssl ts asks every ESSCertID to be in the chain it built, which RFC 2634 §5.4 / RFC 5035 do not ask
            with open(sp, "rb") as f:
                signer = [_pem_block_der(bl) for bl in f.read().split(b"-----BEGIN CERTIFICATE-----")[1:]]
            if len(signer) != 1 or not _is_certificate_der(signer[0]):
                return no("not_issued_by_pinned_tsa", f"signer certificate not read ({len(signer)} written by openssl)")
            one_by_one = _signer_named_by_key_id(der) or _ess_lists_more_than_one(der)
            # §5 step 8 (0.17.0), rule 6 of omega-nucleo-comune: openssl gets only certificates whose key is admitted on
            # `day` (level 2 of openssl takes secp256k1, level 1 RSA of 1024 bits too)
            kept = token_with_admitted_certificates(_reply_of(der), at=day)
            if kept is None:
                return no("not_issued_by_pinned_tsa", "the certificates of the token are not read")
            near = _near_pins(pins, signer + _token_certificates(der), cp, timeout)
            with open(cp, "wb") as f:
                f.write(near)
            good, left = _admitted_pins(near, day, cp, timeout)
            weak_signer = path_key_problem([signer[0]], at=day)   # the key-id form gives openssl the signer by itself
            left += kept[1] + ([weak_signer[0]] if weak_signer else [])
            if kept[1]:
                with open(tp, "wb") as f:
                    f.write(timestamp_token_der(kept[0]))
            usable = _token_certificates(timestamp_token_der(kept[0]))
            first, gp = None, os.path.join(d, "pins_given.pem")
            with open(gp, "wb") as f:
                f.write(good)
            bare, up = os.path.join(d, "bare.der"), os.path.join(d, "path.pem")

            def tries() -> Iterator[Tuple[bytes, Optional[List[bytes]]]]:
                """the pins with every certificate of the token (None), then with each path alone"""
                paths = _paths_up(signer[0], usable, at, d, timeout, len(_pem_ders(good)) + 2)
                for held in itertools.chain((None,), paths):
                    # `openssl verify` exits 1 when it cannot load -CAfile; 0 and 2 are its answers
                    for some in _pin_sets(good, signer[0], lambda: _openssl(["verify", "-partial_chain", "-CAfile", gp, gp],
                                                                            timeout).returncode in (0, 2)):
                        yield some, held
            for some, held in tries() if good and not weak_signer else ():
                if one_by_one:
                    why = _key_id_anchor(der, signer[0], some, at, d, timeout, usable if held is None else held)
                else:
                    with open(cp, "wb") as f:
                        f.write(some)
                    if held is not None:   # the token without its certificates, which are under no signature, and the path
                        with open(bare, "wb") as f:
                            f.write(_without_certificates(der))
                        with open(up, "wb") as f:
                            f.write(some + b"".join(_pem(c) for c in [signer[0]] + held))
                    # LOOSE is -auth_level 1 -propquery "": no link of the chain signed with MD5 or SHA-1 (spec §5 step 8,
                    # 0.15.0); OpenSSL 1.1.1 accepts SHA-1 at level 1 and does not know the second option
                    p = _openssl(["ts", "-verify", *LOOSE, "-token_in", "-in", tp if held is None else bare, "-digest",
                                  hashed.hex(), "-CAfile", cp, "-untrusted", cp if held is None else up, "-partial_chain", "-attime", str(at)], timeout)
                    ok = p.returncode == 0 and b"Verification: OK" in (p.stdout or b"").splitlines()
                    why = None if ok else (p.stderr or b"").decode("utf-8", "replace").strip()[-200:]
                if why is None:
                    break
                first = why if first is None else first
            else:
                if left:
                    first = "%skey not admitted on %s: %s" % (first + "; left out, " if first else "", day, ", ".join(sorted(set(left))))
                return no("not_issued_by_pinned_tsa", first)
        finally:
            shutil.rmtree(d, ignore_errors=True)
        if rec.get("token_sha3") != hashlib.sha3_256(tok.encode("ascii")).hexdigest():   # NEMESIS 15/11/2026: the
            return no("token_sha3_mismatch", str(rec.get("token_sha3"))[:80])          # derived field must agree
        log.append({"ok": True, "reason": None, "detail": gen})
        return True

    def proof_day(i: int, today: str) -> str:
        """spec §5, "The day" (0.17.0): the day record `i` is judged on when the day of the check refuses it. The next record
        of the chain stamps this one with its token: when that record is attested, on its own day, its genTime is a proof
        of existence. Judged once for the chain, from the last record down"""
        key = (today, hashlib.sha256(_canon([lte.evidence_digest, lte.records]).encode()).hexdigest())
        if key not in proofs:
            days = [today]
            for r in reversed(lte.records[1:]):
                out: List[Dict[str, Any]] = []
                gen = str(out[-1]["detail"]) if isinstance(r, dict) and check(r, days[-1], out) else None
                days.append(today if gen is None else min(today, max("%s-%s-%s" % (gen[:4], gen[4:6], gen[6:8]), "1970-01-01")))
            proofs.clear()
            proofs[key] = days[::-1]
        return proofs[key][i]

    def fn(rec: Dict[str, Any]) -> bool:
        today = _check_day()
        mine: List[Dict[str, Any]] = []
        ok = check(rec, today, mine)
        i = next((k for k, r in enumerate(lte.records) if r is rec), None)
        if not ok and i is not None:
            day = proof_day(i, today)
            if day < today:
                mine = []
                ok = check(rec, day, mine)
        log.extend(mine)
        return ok

    setattr(fn, "log", log)   # the closed reason of every answer, in order
    return fn


class _FileToken(LongTermEvidence):
    """a chain of one record whose token stamps the SHA-256 of a file, not an anchor imprint"""
    def anchor_imprint_bytes(self, index: int, own: Dict[str, Any], tsa_hash: str) -> bytes:
        return bytes.fromhex(self.evidence_digest) if tsa_hash == "sha256" else b""


def check_file_token(token_b64: str, sha256: str, tsa_certs: Sequence[Union[str, bytes]], timeout: float = 30.0) -> Dict[str, Any]:
    """spec/TIME_ANCHOR.md §5 for a token over the SHA-256 of a file (art14-filing v0.3 rule 8): {"ok", "reason", "detail"}.
    TimeAnchorNotRun when openssl cannot answer here."""
    try:
        t = repr(gen_time_seconds(rfc3161_tstinfo(decode_token(token_b64))[2]))
    except (TokenRefused, IndexError, ValueError) as e:
        return {"ok": False, "reason": "token_malformed", "detail": str(e)[:200]}
    rec = {"ts_source": "rfc3161", "anchor": ANCHOR, "token_b64": token_b64, "t": t,
           "token_sha3": hashlib.sha3_256(token_b64.encode("ascii")).hexdigest()}
    fn = make_timestamp_trust_fn(_FileToken(evidence_digest=sha256, records=[rec]), tsa_certs, timeout)
    fn(rec)
    out: Dict[str, Any] = getattr(fn, "log")[-1]
    return out
