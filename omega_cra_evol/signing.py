# SPDX-License-Identifier: AGPL-3.0-or-later
"""Ed25519 signing: file key (hex seed, readable by its owner only), signed chain tip (cryptovalid_tip/1, byte-identical payload so
cryptovalid's Python/JS/Go checkers verify it), and the evidence-pack signature sidecar (`<pack>.sig.json`).

Honest scope: a file key proves WHICH key signed, not WHO holds it; for attribution to an organisation put the key
in an HSM/KMS (out of scope here) and pin the public key out of band. Requires the optional `cryptography` package.
"""
from __future__ import annotations

# The names other code may import from this module (provisional tier of API.md: typed, may change in a minor
# release with a changelog note). Everything else here is private. tests/test_api_surface.py keeps the list.
__all__ = [
    "HEX128_RE", "HEX64_RE", "INSTANT_RE", "SIDECAR_KEYS", "SIG_KIND", "SeedNotPrivate", "TIP_KIND", "WEAK_ED25519_KEYS",
    "is_instant", "keygen", "load_key", "pack_digest", "sidecar_fields_ok", "sidecar_path",
    "sidecar_unknown_fields", "sign_pack", "signed_payload", "tip_payload", "verify_pack_signature",
    "verify_tip", "weak_ed25519_key", "write_tip",
]

import errno
import hashlib
import json
import os
import sys
from datetime import datetime, timezone
from typing import Any, Dict, Optional, Tuple

import re

from . import composite
from .ledger import UnreadableFile, parse_line, read_regular, _read_secret_file
from .outputs import OutputNotWritten, write_file
from ._nucleo import ed25519_order
from ._nucleo.files import create_private, private_tmpdir

HEX64_RE = re.compile(r"[0-9a-f]{64}")
HEX128_RE = re.compile(r"[0-9a-f]{128}")



# The 10 encodings of a point of small order: under the identity key R=identity, S=0 verifies on every message and OpenSSL
# accepts it (measured 25/09/2026); under any small-order key a signature on any message can be built by choosing R
# (26/09/2026). Kept for the code that imports it: since 0.17.0 the check is weak_ed25519_key, of which it is a subset
WEAK_ED25519_KEYS = frozenset((
    "0100000000000000000000000000000000000000000000000000000000000000",
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000080",
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
    "0100000000000000000000000000000000000000000000000000000000000080",
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
))


def weak_ed25519_key(pub_hex: str) -> bool:
    """True for a key that RFC 8032 does not decode (y >= p, x = 0 with the sign bit set, no point), of small order or
    (0.17.0) of mixed order. `pub_hex` is lower-case hex of 64 characters. The rule is omega-nucleo-comune's
    `ed25519_order.key_problem` (_nucleo/); the JS, Go and Rust verifiers apply the same one."""
    return ed25519_order.key_problem(bytes.fromhex(pub_hex)) is not None


def ed25519_verify(pub: bytes, sig: bytes, msg: bytes) -> None:
    """Ed25519 under a key `weak_ed25519_key` has let through; an exception when the signature is not valid. 0.17.0: an R
    that RFC 8032 does not decode or of small order is refused too, after the library so that a wrong signature costs no more"""
    _ed()[1].from_public_bytes(pub).verify(sig, msg)
    why = ed25519_order.r_problem(sig)
    if why:
        raise ValueError(why)


def _hex_ok(v: Any, n: int) -> bool:
    """Signature/key hex as the profile writes it: lower-case, exactly n hex characters — `bytes.fromhex` would also
    take spaces, JS `Buffer.from` would truncate at the first non-hex, Rust `from_str_radix` would take '+': one rule."""
    return isinstance(v, str) and (HEX64_RE if n == 64 else HEX128_RE).fullmatch(v) is not None
INSTANT_RE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,9})?(Z|[+-][0-9]{2}:[0-9]{2})")


def is_instant(s: Any) -> bool:
    """RFC 3339 shape AND an instant that exists: month 01-12, a day of that month and year (proleptic Gregorian),
    hour 00-23, minute and second 00-59, offset at most ±23:59. The shape alone let a signature dated 2026-02-30 or
    25:61:61 verify in all four verifiers (measured 26/09/2026). A leap second (:60) is refused: the signer never
    writes one."""
    if not isinstance(s, str) or INSTANT_RE.fullmatch(s) is None:
        return False
    y, mo, d, h, mi, se = int(s[0:4]), int(s[5:7]), int(s[8:10]), int(s[11:13]), int(s[14:16]), int(s[17:19])
    leap = (y % 4 == 0 and y % 100 != 0) or y % 400 == 0
    if not (1 <= mo <= 12 and 1 <= d <= (31, 29 if leap else 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31)[mo - 1]
            and h <= 23 and mi <= 59 and se <= 59):
        return False
    return s.endswith("Z") or (int(s[-5:-3]) <= 23 and int(s[-2:]) <= 59)
from .canonical import canonical_bytes, sha3_hex

TIP_KIND = "cryptovalid_tip/1"


def _ed():
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
    return Ed25519PrivateKey, Ed25519PublicKey, serialization


def _volume_keeps_acls(folder: str) -> bool:
    """Windows: whether the volume of `folder` keeps access lists (FILE_PERSISTENT_ACLS of GetVolumeInformationW; not
    on FAT and exFAT). True when it cannot be read: keygen then takes the stricter way"""
    import ctypes
    from ctypes import wintypes
    try:
        k = ctypes.WinDLL("kernel32", use_last_error=True)
        root = ctypes.create_unicode_buffer(1024)
        flags = wintypes.DWORD()
        if not k.GetVolumePathNameW(os.path.realpath(folder), root, len(root)) or \
                not k.GetVolumeInformationW(root, None, 0, None, None, ctypes.byref(flags), None, 0):
            return True
    except (AttributeError, OSError):
        return True
    return bool(flags.value & 0x00000008)


class SeedNotPrivate(RuntimeError):
    """The volume cannot keep the seed file private (FAT, exFAT; vfat on POSIX): nothing is written unless asked"""


def _acl_has_entries(fd: int) -> bool:
    """macOS: whether the open file has access-list entries. An entry of the folder marked file_inherit (`chmod +a`) is
    copied to every file made in it and is evaluated before the mode (xnu vnode_authorize: an ACL allow is granted
    without the mode bits), so 0600 does not make it private. True when the list cannot be read: the stricter way"""
    import ctypes
    try:
        c = ctypes.CDLL("/usr/lib/libSystem.B.dylib", use_errno=True)
        c.acl_get_fd_np.restype = ctypes.c_void_p
        c.acl_get_fd_np.argtypes = (ctypes.c_int, ctypes.c_int)
        c.acl_get_entry.argtypes = (ctypes.c_void_p, ctypes.c_int, ctypes.POINTER(ctypes.c_void_p))
        c.acl_free.argtypes = (ctypes.c_void_p,)
        ctypes.set_errno(0)
        acl = c.acl_get_fd_np(fd, 0x100)                  # ACL_TYPE_EXTENDED
        if not acl:
            return ctypes.get_errno() != errno.ENOENT     # ENOENT: the file has no list
        try:
            return c.acl_get_entry(acl, 0, ctypes.byref(ctypes.c_void_p())) == 0   # ACL_FIRST_ENTRY: 0 = one exists
        finally:
            c.acl_free(acl)
    except (AttributeError, OSError):
        return True


def _check_private(fd: int, path: str) -> None:
    # POSIX: on vfat the mode comes from the mount (fmask/umask), not from 0600 — read what the file really is
    if os.name == "nt":
        return
    mode = os.fstat(fd).st_mode
    if mode & 0o077:
        raise SeedNotPrivate(f"{path}: the volume does not keep the seed private (mode "
                             f"{mode & 0o777:o}); nothing written, --allow-not-private to write it anyway")
    if sys.platform == "darwin" and _acl_has_entries(fd):
        raise SeedNotPrivate(f"{path}: the file takes access-list entries from its folder (macOS, chmod +a ... "
                             "file_inherit), checked before its mode; nothing written, remove them (chmod -N on the "
                             "folder) or --allow-not-private to write it anyway")


def keygen(path: str, alg: str = "ed25519", allow_not_private: bool = False) -> Dict[str, str]:
    """`alg`: "ed25519", or longterm.SEAL_COMPOSITE for the key of a seal (spec/SEAL_ALGORITHMS.md §3).
    The seed is written only where its file can be private; `allow_not_private` writes it on such a volume anyway"""
    if alg == "ed25519":
        Ed25519PrivateKey, _, ser = _ed()
        sk = Ed25519PrivateKey.generate()
        seed = sk.private_bytes(ser.Encoding.Raw, ser.PrivateFormat.Raw, ser.NoEncryption())
        pub = sk.public_key().public_bytes(ser.Encoding.Raw, ser.PublicFormat.Raw).hex()
    elif alg == composite.SIGN_ALG:
        seed = composite.generate_p384()
        pub = composite.public_key_p384(seed).hex()
    else:
        raise ValueError(f"unknown algorithm: {alg}")
    # O_EXCL: an existing key is never overwritten (a second keygen on the same path would orphan every
    # signature made with the first key — council finding, 15/09/2026)
    # The seed is written to a private file of the core (0600), then linked to `path`: os.link refuses an existing path as
    # O_EXCL did, and the key appears only whole. On Windows a mode sets only the read-only attribute and a new file has
    # the access list inherited from its folder (19/12/2026): the file is made inside a folder of the core that is already
    # this user's only, so it is never open to another user, not even for the time it takes to set its own list (a handle
    # opened in that time would keep reading: access is checked when a handle is opened).
    # The folder is the one the system resolves `path` in: abspath would cut "link/.." by text, another folder.
    folder = os.path.dirname(path) or os.curdir

    def exclusive():
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        if not allow_not_private:
            try:
                _check_private(fd, path)
            except SeedNotPrivate:
                os.close(fd)
                os.unlink(path)
                raise
        try:
            try:
                f = os.fdopen(fd, "w", encoding="utf-8")
            except OSError:
                os.close(fd)               # Windows does not remove a file that is still open
                raise
            with f:
                f.write(seed.hex())
        except OSError:
            os.unlink(path)                # a half-written seed would block the next keygen (O_EXCL)
            raise
    tmp = box = None
    try:
        if os.name == "nt" and not _volume_keeps_acls(folder):
            if not allow_not_private:      # FAT, exFAT: no access lists there, the file would be as open as the volume is
                raise SeedNotPrivate(f"{path}: the volume keeps no access lists (FAT, exFAT); nothing written, "
                                     "--allow-not-private to write it anyway")
            exclusive()
            return {"keyfile": path, "public_key_hex": pub}
        if os.name == "nt":
            box = private_tmpdir(".keygen-", folder)
        fd, tmp = create_private(box or folder, ".keygen-", ".tmp")
        if not allow_not_private:
            try:
                _check_private(fd, path)
            except SeedNotPrivate:
                os.close(fd)               # tmp is removed below
                raise
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(seed.hex())
            f.flush()
            os.fsync(f.fileno())
        try:
            os.link(tmp, path)
        except FileExistsError:
            raise
        except OSError:
            if os.name == "nt":
                raise                      # a volume with access lists: no file private from its birth at `path`
            # shortcut: no hard links here (9p, FAT, some shares): the exclusive create of 0.14 (0600); upgrade if the
            # core gains a private create at a given path
            exclusive()
    except FileExistsError:
        raise                              # the refusal above, not a failed write
    except OSError as e:
        raise OutputNotWritten(f"{path}: {e.strerror or e}") from None
    finally:
        for remove, what in ((os.unlink, tmp), (os.rmdir, box)):
            if what is not None:
                try:
                    remove(what)
                except OSError:
                    pass
    return {"keyfile": path, "public_key_hex": pub}


def load_key(path: str) -> Tuple[Any, str]:
    """(private key object, public key hex). Load ONCE and keep it — never re-read in a hot path."""
    # a regular file within the bound: a FIFO or a device in place of the seed file is refused unread (18/11/2026)
    return _key_of(_read_secret_file(path))


def _key_of(raw: bytes) -> Tuple[Any, str]:
    Ed25519PrivateKey, _, ser = _ed()
    try:   # a decoding error names one byte of the file and its position: not repeated (0.13.2)
        seed = bytes.fromhex(raw.decode("utf-8").strip())
    except (UnicodeDecodeError, ValueError):
        raise ValueError("the key file is not an Ed25519 seed (64 hex digits)") from None
    sk = Ed25519PrivateKey.from_private_bytes(seed)
    return sk, sk.public_key().public_bytes(ser.Encoding.Raw, ser.PublicFormat.Raw).hex()


# ── signed chain tip (cryptovalid_tip/1) ──────────────────────────────────────
def tip_payload(entries: int, ledger_id: str, tip_sha256: str, ts: str) -> bytes:
    return json.dumps({"entries": entries, "kind": TIP_KIND, "ledger_id": ledger_id, "tip_sha256": tip_sha256, "ts": ts},
                      sort_keys=True, separators=(",", ":")).encode()


def write_tip(out: str, key: Tuple[Any, str], entries: int, ledger_id: str, tip_sha256: str, ts: Optional[str] = None) -> Dict[str, Any]:
    sk, pk = key
    ts = ts or datetime.now(timezone.utc).isoformat(timespec="seconds")
    tip = {"kind": TIP_KIND, "entries": entries, "ledger_id": ledger_id, "tip_sha256": tip_sha256, "ts": ts,
           "log_pubkey_hex": pk, "signature_hex": sk.sign(tip_payload(entries, ledger_id, tip_sha256, ts)).hex()}
    from .outputs import commit_tmp, write_tmp
    commit_tmp(write_tmp(out, json.dumps(tip, separators=(",", ":"), sort_keys=True)), out)   # OutputNotWritten (an OSError)
    return tip


def verify_tip(tip: Dict[str, Any], trusted_pubkey_hex: str, entries: int, ledger_id: str, tip_sha256: str) -> Dict[str, Any]:
    """Minimal checker (the full profile lives in cryptovalid ≥ 0.11.3; this one is for self-tests)."""
    if not trusted_pubkey_hex:
        return {"ok": False, "error": "tip_untrusted: no trusted log key given"}
    if not isinstance(tip, dict) or tip.get("kind") != TIP_KIND:
        return {"ok": False, "error": "tip_invalid: not a cryptovalid_tip/1 document"}
    # field TYPES as the three independent verifiers require them (a string "3" is not an entry count, a bool is not an int)
    n = tip.get("entries")
    if isinstance(n, bool) or not isinstance(n, int) or n < 0 or not all(isinstance(tip.get(k), str) for k in ("ledger_id", "tip_sha256", "ts", "signature_hex")):
        return {"ok": False, "error": "tip_invalid: bad field types"}
    if not (HEX64_RE.fullmatch(tip["ledger_id"]) and HEX64_RE.fullmatch(tip["tip_sha256"]) and is_instant(tip["ts"])
            and _hex_ok(tip["signature_hex"], 128) and _hex_ok(trusted_pubkey_hex, 64)):
        return {"ok": False, "error": "tip_invalid: bad fields"}
    lk = tip.get("log_pubkey_hex")
    if lk not in (None, "") and lk != trusted_pubkey_hex:   # "" = absent (cryptovalid profile, as Go/JS); a non-string never equals the key
        return {"ok": False, "error": "tip_invalid: tip log key differs from the trusted log key"}
    if weak_ed25519_key(trusted_pubkey_hex):
        return {"ok": False, "error": "tip_invalid: weak log key (small or mixed order, or not a point)"}
    # 0.6.0 review: what needs no library is judged first — a tip that is not a well-formed cryptovalid_tip/1 is
    # `tip_invalid` on every host; only the signature itself is unchecked without `cryptography`
    try:
        _ed()
    except ImportError:
        return {"ok": False, "error": "tip_unchecked: a signed tip is present but cannot be checked here (cryptography not installed: pip install 'omega-cra-evol[sign]', or use the JS/Go/Rust verifier)"}
    try:
        ed25519_verify(bytes.fromhex(trusted_pubkey_hex), bytes.fromhex(tip["signature_hex"]), tip_payload(n, tip["ledger_id"], tip["tip_sha256"], tip["ts"]))
    except Exception as e:  # noqa: BLE001
        return {"ok": False, "error": f"tip_invalid: {type(e).__name__}"}
    if n != entries:
        return {"ok": False, "error": "tail_truncated" if entries < n else "unsealed_tail"}
    if tip["ledger_id"] != ledger_id:
        return {"ok": False, "error": "tip_of_another_ledger"}
    if tip["tip_sha256"] != tip_sha256:
        return {"ok": False, "error": "tail_rewritten"}
    return {"ok": True}


# ── evidence-pack signature sidecar ───────────────────────────────────────────
def sidecar_path(pack_path: str) -> str:
    """`<pack path>.sig.json` — the string as given, no normalisation (the three verifiers append the suffix to the argument as is)."""
    return str(pack_path) + ".sig.json"


def pack_digest(pack: Dict[str, Any]) -> str:
    """pack_sha3 recomputed FROM CONTENT (never trusted from the field)."""
    return sha3_hex({k: v for k, v in pack.items() if k != "pack_sha3"})


SIG_KIND = "cra_pack_sig/1"


SIDECAR_KEYS = frozenset({"signed_pack_sha3", "signer_id", "signed_utc", "public_key_hex", "signature_hex", "alg", "fingerprint"})   # closed (2026-10-10)


def sidecar_unknown_fields(side: Dict[str, Any]) -> list:
    """Closed schema (2026-10-10): the sidecar is exactly the fields `sign_pack` writes. Measured on 0.4.0: a sidecar with a
    key nobody defined verified `trusted-signed` with no trace in the receipt (the sidecar is outside every digest)."""
    return sorted(k for k in side if k not in SIDECAR_KEYS)


def sidecar_fields_ok(side: Dict[str, Any]) -> bool:
    return (all(isinstance(side.get(k), str) and side.get(k) for k in ("signed_pack_sha3", "signer_id", "signed_utc", "public_key_hex", "signature_hex"))
            and is_instant(side["signed_utc"]) and ("alg" not in side or isinstance(side["alg"], str)))


def signed_payload(side: Dict[str, Any]) -> bytes:
    """Domain-separated, canonical bytes that the sidecar signature covers."""
    return canonical_bytes({"kind": SIG_KIND, "signed_pack_sha3": side["signed_pack_sha3"], "signer_id": side["signer_id"],
                            "signed_utc": side["signed_utc"], "public_key_hex": side["public_key_hex"], "alg": side.get("alg", "Ed25519")})


def sign_pack(pack_path: str, key: Tuple[Any, str], signer_id: str) -> Dict[str, Any]:
    sk, pk = key
    if not isinstance(signer_id, str) or not signer_id:
        raise ValueError("signer_id must be a non-empty string")
    pack = parse_line(read_regular(pack_path).decode("utf-8"))     # a regular file within the bound, as the verifier reads it
    digest = pack_digest(pack)
    if pack.get("pack_sha3") != digest:
        raise ValueError("pack_sha3 does not match the pack content: refusing to sign a broken pack")
    side = {"signer_id": signer_id, "public_key_hex": pk, "alg": "Ed25519",
            "fingerprint": hashlib.sha256(bytes.fromhex(pk)).hexdigest()[:16],
            "signed_pack_sha3": digest, "signed_utc": datetime.now(timezone.utc).isoformat(timespec="seconds")}
    # the signature covers WHO signed and WHEN, not only the digest (a sidecar with a rewritten signer_id must fail)
    side["signature_hex"] = sk.sign(signed_payload(side)).hex()
    write_file(sidecar_path(pack_path), json.dumps(side, indent=1, sort_keys=True))   # whole or not at all (OutputNotWritten)
    return {"signed": True, "sidecar": str(sidecar_path(pack_path)), "fingerprint": side["fingerprint"]}


def verify_pack_signature(pack_path: str, trust_store: Optional[Dict[str, str]] = None, pack: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """PASS / FAIL / SKIP. Content-binding first (digest recomputed), then signature-binding, then the optional
    trust store {signer_id: public_key_hex} — a valid signature from an unknown signer is 'signed', not 'trusted'."""
    sp = sidecar_path(pack_path)
    try:                                                # one rule in the four: lstat ENOENT/ENOTDIR = no sidecar; any other error = a sidecar path that cannot be used
        os.lstat(sp)
    except (FileNotFoundError, NotADirectoryError):
        return {"status": "SKIP", "reason": "not_present", "detail": "pack not signed"}
    except OSError as e:
        return {"status": "FAIL", "reason": "unreadable", "detail": f"sidecar path unusable ({e.errno}: {e.strerror})"}
    try:                                                # a regular file within MAX_DOC_BYTES (a FIFO / device is a FAIL, never a hang)
        side = parse_line(read_regular(sp).decode("utf-8"))              # strict: duplicate keys / NaN / UTF-8 refused like the verifiers
        if pack is None:
            pack = parse_line(read_regular(pack_path).decode("utf-8"))   # the verifier passes the pack it already read (read once)
    except (OSError, ValueError, RecursionError) as e:   # 0.6.0 reason: a host read error is `unreadable`; content is `sidecar_malformed`
        why = "unreadable" if isinstance(e, OSError) and not isinstance(e, UnreadableFile) else "sidecar_malformed"
        return {"status": "FAIL", "reason": why, "detail": f"unreadable: {str(e)[:120]}"}
    if not isinstance(side, dict) or not isinstance(pack, dict):
        return {"status": "FAIL", "reason": "sidecar_malformed", "detail": "sidecar or pack is not a JSON object"}
    unknown = sidecar_unknown_fields(side)
    if unknown:
        return {"status": "FAIL", "reason": "sidecar_malformed", "detail": "sidecar field not in the closed schema: " + ", ".join(unknown)[:120]}
    try:
        digest = pack_digest(pack)
    except TypeError as e:
        return {"status": "FAIL", "reason": "digest_mismatch", "detail": f"pack not canonicalisable: {e}"}
    if pack.get("pack_sha3") != digest:
        return {"status": "FAIL", "reason": "digest_mismatch", "detail": "content does not match pack_sha3 (modified after signing)"}
    if side.get("signed_pack_sha3") != digest:
        return {"status": "FAIL", "reason": "digest_mismatch", "detail": "pack changed after signature (digest differs from the signed one)"}
    if not sidecar_fields_ok(side):   # the signed fields must exist as strings (a missing field is never signed "as null")
        return {"status": "FAIL", "reason": "sidecar_malformed", "detail": "sidecar field missing or not a string (signed_pack_sha3, signer_id, signed_utc instant, public_key_hex, signature_hex; alg if present)"}
    if not (_hex_ok(side.get("public_key_hex"), 64) and _hex_ok(side.get("signature_hex"), 128)):
        return {"status": "FAIL", "reason": "signature_invalid", "detail": "signature invalid for the declared key (key/signature must be lower-case hex of exact length)"}
    if weak_ed25519_key(side["public_key_hex"]):
        return {"status": "FAIL", "reason": "signature_invalid", "detail": "signature invalid for the declared key (weak key: small or mixed order, or not a point)"}
    # 0.6.0 review: a sidecar whose fields are missing, mistyped or malformed is `sidecar_malformed` / `signature_invalid`
    # on every host; only the signature itself is unchecked without `cryptography`
    try:
        _ed()
    except ImportError:
        # Fail-closed, and now SAID so in the verdict: this host could not run the check, so it is an absence rather
        # than a finding about the pack. Measured 24/09/2026 while building the 0.3.1 release: a pack signed minutes
        # earlier with the KMS key verified as authenticity=FAIL in a venv without `cryptography` — our own missing
        # library reported with the value of a bad signature, on our own release artifact.
        return {"status": "FAIL", "assessed": False, "reason": "instrument_failure",
                "detail": "signature present but NOT checkable here (cryptography not installed: pip install 'omega-cra-evol[sign]', or use the JS/Go/Rust verifier)"}
    try:
        ed25519_verify(bytes.fromhex(side["public_key_hex"]), bytes.fromhex(side["signature_hex"]), signed_payload(side))
    except Exception as e:  # noqa: BLE001
        return {"status": "FAIL", "reason": "signature_invalid", "detail": f"signature invalid for the declared key ({type(e).__name__})"}
    fp = hashlib.sha256(bytes.fromhex(side["public_key_hex"])).hexdigest()[:16]   # recomputed, never echoed
    # absent = not declared; PRESENT must be the key's fingerprint — `null` is a malformed value like any other non-match
    # (the signer always writes the 16-hex string). Measured 25/09/2026: `fingerprint: null` passed in the five while an
    # int / list / object failed: absent != null.
    if "fingerprint" in side and side["fingerprint"] != fp:
        return {"status": "FAIL", "reason": "signature_invalid", "detail": "declared fingerprint does not match the signing key"}
    if not isinstance(side.get("signer_id"), str):
        return {"status": "FAIL", "reason": "sidecar_malformed", "detail": "signer_id must be a string"}
    out = {"status": "PASS", "signer_id": side.get("signer_id"), "fingerprint": fp, "trusted": False}
    if trust_store is not None:
        expected = trust_store.get(side.get("signer_id", ""))
        out["trusted"] = bool(expected) and expected == side.get("public_key_hex")
        out["detail"] = "trusted-signed" if out["trusted"] else "signed by a key NOT in the trust store"
    else:
        out["detail"] = "signed (signer not compared with a trust store)"
    return out
