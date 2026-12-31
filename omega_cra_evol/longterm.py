# SPDX-License-Identifier: AGPL-3.0-or-later
"""Long-term evidence seal for the 10-year CRA retention: a chain of archive timestamps in the spirit of RFC 4998
(Evidence Record Syntax) / eIDAS LTA, crypto-agile.

Each record signs the evidence digest + the WHOLE previous chain (+ an optional stronger re-hash), so a renewal
cannot be grafted, reordered or applied to a different digest without breaking every later signature. The
algorithm registry holds Ed25519 and the composite ML-DSA-65 with ECDSA P-384 of RFC 10073 (spec/SEAL_ALGORITHMS.md), both
from the optional `cryptography` dependency; the caller can register others (`register_algorithm`) — NIST IR 8547 (final, October 2026, §4.1.1 Table 2) deprecates
the quantum-vulnerable signatures (EdDSA included) after 2030 and disallows them after 2035 under NIST standards and
guidelines, inside the retention window that starts today, so the seal MUST be renewable.

Honest scope: with ts_source="asserted" the time is the prover's claim, NOT an objective anchor; pass
ts_source="rfc3161" (or "ots") only after obtaining a third-party timestamp, and inject `timestamp_trust_fn`
at verification time. The verdict says whether temporal trust was VERIFIED or ASSUMED.
"""
from __future__ import annotations

# The names other code may import from this module (provisional tier of API.md: typed, may change in a minor
# release with a changelog note). Everything else here is private. tests/test_api_surface.py keeps the list.
__all__ = [
    "ANCHOR", "ANCHOR_HASHES", "ANCHOR_OWN", "AlgorithmPolicy", "DEFAULT_HASH", "HASHES", "LongTermEvidence",
    "NIST_IR_8547_DEPRECATED_AFTER",
    "NIST_IR_8547_DISALLOWED_AFTER", "REGISTRY", "SEAL_COMPOSITE", "SEAL_CTX", "Signer", "load_seal_key", "register_algorithm",
    "register_hash",
]

import base64
import hashlib
import json
import math
import re
from dataclasses import dataclass, field
from fractions import Fraction
from typing import Any, Callable, Dict, List, Optional, Tuple

from . import composite


HASHES: Dict[str, Callable[[bytes], "hashlib._Hash"]] = {"sha3-256": hashlib.sha3_256, "sha2-512": hashlib.sha512}
DEFAULT_HASH = "sha3-256"

# spec/TIME_ANCHOR.md (cra-lta-time-anchor/1, 15/11/2026): what the RFC 3161 token of a record stamps. Proposed by
# Athena's review of 15/11/2026.
ANCHOR = "cra-lta-time-anchor/1"
ANCHOR_OWN = ("alg", "anchor", "ephemeral_key", "hash", "pub", "rehash", "ts_source")   # §2: the fields before the token
_RECORD_FIELDS = frozenset(ANCHOR_OWN + ("sig", "t", "token_b64", "token_sha3"))   # spec/SEAL_ALGORITHMS.md §6
TS_SOURCES = ("asserted", "ots", "rfc3161")


def _legacy_ts_source(rec: Dict[str, Any]) -> bool:
    """spec/SEAL_ALGORITHMS.md §6: 0.1.0 to 0.8.0 wrote the name given to `cra seal --ts-source`, any string, the empty
    one too, and a record whose name was not "asserted" always carried its token. Such a record keeps verifying
    (SUPPORT.md: evidence already written keeps verifying); the result lists it in `legacy_ts_source`. Its time is never
    attested: only "rfc3161" is (spec/TIME_ANCHOR.md). A name that is not a string, which only a call of the Python API
    of those releases against its type could write, stays refused."""
    source, tok = rec.get("ts_source"), rec.get("token_b64")
    return isinstance(source, str) and source not in TS_SOURCES and isinstance(tok, str) and tok != ""
ANCHOR_HASHES: Dict[str, Callable[[bytes], "hashlib._Hash"]] = {"sha256": hashlib.sha256, "sha3-256": hashlib.sha3_256}


def _odd_values(rec: Dict[str, Any]) -> List[str]:
    """spec/SEAL_ALGORITHMS.md §6: the fields of a record (its `t` read by float()) whose value `seal` never writes; an
    absent field is none"""
    t, tok, source = float(rec["t"]), rec.get("token_b64"), rec.get("ts_source", "asserted")
    fine = {"anchor": rec.get("anchor", ANCHOR) == ANCHOR,
            "ephemeral_key": isinstance(rec.get("ephemeral_key", False), bool),
            "rehash": isinstance(rec.get("rehash", ""), str),
            "t": math.isfinite(t) and rec["t"] == repr(t),
            "token_b64": isinstance(tok, str) or ("token_b64" not in rec and source not in ("ots", "rfc3161")),
            "ts_source": source in TS_SOURCES or _legacy_ts_source(rec)}
    return sorted(k for k, ok in fine.items() if not ok)


def _token_respelled(rec: Dict[str, Any]) -> bool:
    """spec/TIME_ANCHOR.md §12: a token `seal` took up to 0.17.0 in a base64 whose unused bits are not zero. Its bytes are those
    of the token and the seal keeps verifying; the result lists the record"""
    try:
        raw = base64.b64decode(rec["token_b64"].encode("ascii"), validate=True)
    except (KeyError, AttributeError, ValueError):
        return False
    return base64.b64encode(raw).decode("ascii") != rec["token_b64"]


def _exact_gen_time(rec: Any) -> Optional[Fraction]:
    """spec/TIME_ANCHOR.md §3 (0.13.0): the exact value of the genTime of an anchored rfc3161 record whose `t` is the
    rendering of that genTime (a Fraction: no float), else None (the record is ordered by float(t), as before). Two
    genTime closer than the double's spacing (2^-22 s from 2004 to 2038) have the same `t`."""
    import base64 as _b64
    import binascii
    from .rfc3161_token import TokenRefused, gen_time_seconds, rfc3161_tstinfo
    if not isinstance(rec, dict) or rec.get("ts_source") != "rfc3161" or rec.get("anchor") != ANCHOR \
            or not isinstance(rec.get("token_b64"), str):
        return None
    try:
        gen = rfc3161_tstinfo(_b64.b64decode(rec["token_b64"].encode("ascii"), validate=True))[2]
        if rec.get("t") != repr(gen_time_seconds(gen)):
            return None
        whole = Fraction(int(gen_time_seconds(gen[:14] + "Z")))
        frac = gen[15:-1] if gen[14:15] == "." else ""
        return whole + (Fraction(int(frac), 10 ** len(frac)) if frac else 0)
    except (TokenRefused, IndexError, ValueError, binascii.Error, UnicodeEncodeError):
        return None


def register_hash(name: str, ctor: Callable) -> None:
    """Hash agility for the seal chain (the signature is not the only primitive that ages over 10 years)."""
    HASHES[name] = ctor


def _digest(hash_alg: str, b: bytes) -> str:
    if hash_alg not in HASHES:
        raise ValueError(f"unknown hash: {hash_alg}")
    return HASHES[hash_alg](b).hexdigest()


def _canon(obj) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def _ed_gen():
    from cryptography.hazmat.primitives.asymmetric import ed25519
    sk = ed25519.Ed25519PrivateKey.generate()
    return sk, sk.public_key().public_bytes_raw().hex()


# NIST IR 8547 (final, October 2026, https://doi.org/10.6028/NIST.IR.8547, §4.1.1 Table 2): quantum-vulnerable digital
# signatures (EdDSA of at least 128 bits, Ed25519 included) "Deprecated after 2030", "Disallowed after 2035". The same
# section puts "deprecate ... after 2030" in place of the disallowance SP 800-57 had projected "on January 1, 2031";
# read so, the instants are 2031-01-01 and 2036-01-01 (0.1.0 to 0.12.0 used
# 2030-01-01 and 2035-01-01, one year earlier; aligned with the text in 0.13.0, spec/LEGAL_BASIS.md re-check of
# 17/11/2026). Used as the DEFAULT policy so that "always valid" is never the silent default.
NIST_IR_8547_DISALLOWED_AFTER = 2082758400.0   # 2036-01-01T00:00:00Z
NIST_IR_8547_DEPRECATED_AFTER = 1924992000.0   # 2031-01-01T00:00:00Z


def _ed_sign(sk, msg: bytes) -> str:
    return sk.sign(msg).hex()


def _ed_verify(pub_hex: str, sig_hex: str, msg: bytes) -> Optional[bool]:
    """None: not checked here (spec/SEAL_ALGORITHMS.md §5)"""
    from .signing import _ed, ed25519_verify, weak_ed25519_key
    try:
        if not re.fullmatch(r"[0-9a-f]{64}", pub_hex) or not re.fullmatch(r"[0-9a-f]{128}", sig_hex):
            return False          # spec/SEAL_ALGORITHMS.md: lower-case hex, one spelling (0.15.0)
        if weak_ed25519_key(pub_hex):
            return False
        try:
            _ed()
        except ImportError:
            return None
        ed25519_verify(bytes.fromhex(pub_hex), bytes.fromhex(sig_hex), msg)
        return True
    except Exception:  # noqa: BLE001 — any failure is one verdict
        return False


SEAL_COMPOSITE = composite.SIGN_ALG   # spec/SEAL_ALGORITHMS.md §2
SEAL_CTX = b"CRA-LTA-1"


def _composite_gen() -> Tuple[bytes, str]:
    sk = composite.generate_p384()
    return sk, composite.public_key_p384(sk).hex()


def _composite_sign(sk: bytes, msg: bytes) -> str:
    return composite.sign_p384(sk, msg, SEAL_CTX).hex()


def _composite_verify(pub_hex: str, sig_hex: str, msg: bytes) -> Optional[bool]:
    """None: not checked here (spec/SEAL_ALGORITHMS.md §5)"""
    if not re.fullmatch(r"(?:[0-9a-f]{2})+", pub_hex) or not re.fullmatch(r"(?:[0-9a-f]{2})+", sig_hex):
        return False
    try:
        r = composite.verify(SEAL_COMPOSITE, bytes.fromhex(pub_hex), msg, bytes.fromhex(sig_hex), SEAL_CTX)
    except Exception:  # noqa: BLE001 — any failure is one verdict
        return False
    return None if r["stage"] == "BACKEND_MISSING" else r["ok"]


REGISTRY: Dict[str, Dict[str, Callable]] = {
    "ed25519": {"gen": _ed_gen, "sign": _ed_sign, "verify": _ed_verify},
    SEAL_COMPOSITE: {"gen": _composite_gen, "sign": _composite_sign, "verify": _composite_verify},
}


def load_seal_key(path: str) -> Tuple[str, Tuple[Any, str]]:
    """(algorithm, (private key, public key hex)) of a key file; its length says which (spec/SEAL_ALGORITHMS.md §3)"""
    from .ledger import _read_secret_file
    from .signing import _key_of
    raw = _read_secret_file(path).strip()
    if len(raw) == 2 * composite.COMPOSITE_SK_LEN:
        try:
            sk = bytes.fromhex(raw.decode("ascii"))
        except ValueError:   # UnicodeDecodeError too: neither is repeated, both name bytes of the file
            raise ValueError("the key file is not a composite private key (192 hex digits)") from None
        return SEAL_COMPOSITE, (sk, composite.public_key_p384(sk).hex())
    return "ed25519", _key_of(raw)      # of the bytes whose length was looked at


def register_algorithm(name: str, gen: Callable, sign: Callable, verify: Callable) -> None:
    """Crypto-agility hook: another signer. `verify` answers True, False, or None when it cannot be checked here."""
    REGISTRY[name] = {"gen": gen, "sign": sign, "verify": verify}


class Signer:
    def __init__(self, alg: str, key: Optional[tuple] = None):
        """key = (private, public_hex) of an EXISTING identity (pinned by the verifier); None = ephemeral key, which
        proves integrity of the chain but NOT who sealed it (declared by `ephemeral`)."""
        if alg not in REGISTRY:
            raise ValueError(f"unknown algorithm: {alg}")
        self.alg = alg
        self.ephemeral = key is None
        self._sk, self.pub = key if key is not None else REGISTRY[alg]["gen"]()

    def sign(self, msg: bytes) -> str:
        return REGISTRY[self.alg]["sign"](self._sk, msg)


@dataclass
class AlgorithmPolicy:
    """alg (signature OR hash name) -> epoch instant after which it is considered broken (None = not broken)."""
    broken_after: Dict[str, Optional[float]] = field(default_factory=dict)

    def trusted_at(self, alg: str, t: float) -> bool:
        b = self.broken_after.get(alg)
        return b is None or t < b

    @classmethod
    def nist_ir_8547(cls) -> "AlgorithmPolicy":
        return cls({"ed25519": NIST_IR_8547_DISALLOWED_AFTER})


@dataclass
class LongTermEvidence:
    evidence_digest: str
    records: List[Dict] = field(default_factory=list)

    def _msg(self, prefix_len: int, current: Dict, hash_alg: str = DEFAULT_HASH) -> bytes:
        """Signed message of record `prefix_len`: the digest, EVERY previous record, and the current record's own
        fields (t, ts_source, token, pub, alg, hash, rehash…) minus its signature — like an ERS archive timestamp
        covering its own time. Without that, the outer seal's time and time-source could be rewritten freely
        (council round 3, four minds)."""
        own = {k: v for k, v in current.items() if k != "sig"}
        return bytes.fromhex(_digest(hash_alg, _canon([self.evidence_digest, self.records[:prefix_len], own]).encode()))

    def _anchor_own(self, signer: Signer, hash_alg: str, stronger_digest: Optional[str]) -> Dict:
        return {"alg": signer.alg, "anchor": ANCHOR, "ephemeral_key": signer.ephemeral, "hash": hash_alg,
                "pub": signer.pub, "rehash": stronger_digest or "", "ts_source": "rfc3161"}

    def anchor_imprint_bytes(self, index: int, own: Dict, tsa_hash: str) -> bytes:
        """spec/TIME_ANCHOR.md §2: H("cra-lta-time-anchor/1\n" || canon([D, records[0..index-1], own])), own reduced to
        ANCHOR_OWN."""
        if tsa_hash not in ANCHOR_HASHES:
            raise ValueError(f"tsa_hash must be one of {sorted(ANCHOR_HASHES)}")
        body = _canon([self.evidence_digest, self.records[:index], {k: own.get(k) for k in ANCHOR_OWN}])
        return ANCHOR_HASHES[tsa_hash]((ANCHOR + "\n" + body).encode("utf-8")).digest()

    def anchor_imprint(self, signer: Signer, hash_alg: str = DEFAULT_HASH, stronger_digest: Optional[str] = None,
                       tsa_hash: str = "sha256") -> str:
        """The hex digest to ask a TSA to stamp for the NEXT record sealed by `signer` (spec/TIME_ANCHOR.md §2, §4):
        request it with `tsa_hash` (sha256 or sha3-256), then call `seal(signer, None, "rfc3161", ..., token_b64=...)`
        with the same arguments."""
        return self.anchor_imprint_bytes(len(self.records), self._anchor_own(signer, hash_alg, stronger_digest), tsa_hash).hex()

    def seal(self, signer: Signer, t: Optional[float], ts_source: str = "asserted", stronger_digest: Optional[str] = None,
             hash_alg: str = DEFAULT_HASH, token_b64: Optional[str] = None) -> Dict:
        """ts_source is one of "asserted", "rfc3161", "ots"; "rfc3161" and "ots" REQUIRE the token. An "ots" token's SHAPE
        is checked (the OpenTimestamps file header). An "rfc3161" token (spec/TIME_ANCHOR.md, since 0.12.0)
        must be a TimeStampResp / TimeStampToken whose messageImprint is `anchor_imprint` of this record
        (SHA-256 or SHA3-256 over the digest, every previous record and this record's own fields); `t` is taken from
        its genTime (`t` None, or equal to it); the record carries `anchor`. A token over the bare digest, the shape of
        0.9.0-0.11.1, is refused. Nothing here verifies the token's signature or TSA: that is the `timestamp_trust_fn`
        of `verify` (omega_cra_evol.time_anchor.make_timestamp_trust_fn, with the TSA certificates the verifier
        pins)."""
        from .rfc3161_token import OID_SHA256, OID_SHA3_256, TokenRefused, check_token, decode_token, gen_time_seconds, rfc3161_tstinfo
        # spec/SEAL_ALGORITHMS.md §6: nothing is signed that `verify` would refuse as a value `seal` never writes
        if stronger_digest is not None and not isinstance(stronger_digest, str):
            raise ValueError("stronger_digest: a string, or None")
        if t is not None and not math.isfinite(float(t)):
            raise ValueError("t: a finite number of seconds")
        rehash = stronger_digest or ""
        anchor = None
        if ts_source == "rfc3161":
            if not isinstance(token_b64, str) or not token_b64:
                raise TokenRefused("ts_source 'rfc3161' needs the timestamp token (token_b64)")
            raw = decode_token(token_b64)
            try:
                alg_oid, hashed, gen = rfc3161_tstinfo(raw)
            except TokenRefused as e:
                raise TokenRefused(f"the token is not an RFC 3161 TimeStampResp / TimeStampToken: {e}") from None
            except (IndexError, ValueError) as e:
                raise TokenRefused(f"the token is not an RFC 3161 TimeStampResp / TimeStampToken: {type(e).__name__}") from None
            name = {OID_SHA256: "sha256", OID_SHA3_256: "sha3-256"}.get(alg_oid)
            own = self._anchor_own(signer, hash_alg, stronger_digest)
            if name is None:
                raise TokenRefused(f"the token's hash algorithm {alg_oid} is not SHA-256 or SHA3-256 (spec/TIME_ANCHOR.md §2)")
            want = self.anchor_imprint_bytes(len(self.records), own, name)
            if hashed != want:
                why = (" (it stamps the bare digest: the shape of 0.9.0-0.11.1, refused since spec/TIME_ANCHOR.md)"
                       if hashed == bytes.fromhex(self.evidence_digest) else "")
                raise TokenRefused(f"the token's imprint {hashed.hex()[:64]} is not this record's anchor imprint {want.hex()} "
                                   f"({name}, spec/TIME_ANCHOR.md §2){why}")
            gt = gen_time_seconds(gen)
            if t is not None and float(t) != gt:
                raise TokenRefused(f"t {float(t)!r} is not the token's genTime {gen} ({gt!r}): spec/TIME_ANCHOR.md §3")
            t, anchor = gt, ANCHOR
        else:
            check_token(ts_source, token_b64, self.evidence_digest)
            if t is None:
                raise ValueError("t is required unless ts_source is 'rfc3161' (where it is the token's genTime)")
        # t is stored as repr(float): Python's repr is the shortest round-trip string, float(repr(x)) == x exactly
        rec = {"alg": signer.alg, "hash": hash_alg, "t": repr(float(t)), "pub": signer.pub, "ts_source": ts_source,
               "rehash": rehash, "ephemeral_key": signer.ephemeral}
        if anchor is not None:
            rec["anchor"] = anchor
        if token_b64:
            rec["token_b64"] = token_b64
            rec["token_sha3"] = hashlib.sha3_256(token_b64.encode()).hexdigest()
        rec["sig"] = signer.sign(self._msg(len(self.records), rec, hash_alg))
        self.records.append(rec)
        return rec

    def verify(self, now: float, policy: Optional[AlgorithmPolicy] = None, timestamp_trust_fn: Optional[Callable[[Dict], bool]] = None,
               trusted_pubs: Optional[set] = None) -> Dict:
        """policy None → NIST IR 8547 dates; trusted_pubs pins the FIRST signer (identity is external to the chain:
        a chain over a known digest can be re-created by anyone with a fresh key — the pin is what says who sealed)."""
        if trusted_pubs is not None and not isinstance(trusted_pubs, (set, frozenset, list, tuple)):
            raise ValueError("trusted_pubs: a set of public keys (a bare string would match any key it contains)")
        reasons: List[str] = []
        policy = policy or AlgorithmPolicy.nist_ir_8547()
        if not self.records:
            return {"ok": False, "reasons": ["empty chain (no archive timestamp)"], "temporal_trust": "n/a"}
        for i, rec in enumerate(self.records):   # shape first: a malformed record is a reason, never a KeyError
            if not isinstance(rec, dict) or not all(isinstance(rec.get(k), str) for k in ("alg", "pub", "sig", "t")) \
                    or not isinstance(rec.get("hash", DEFAULT_HASH), str):   # NEMESIS 15/11/2026: a list was a TypeError
                return {"ok": False, "reasons": [f"record {i}: malformed (alg/pub/sig/t, and hash if present, must be strings)"],
                        "temporal_trust": "n/a", "chain_len": len(self.records)}
            try:
                float(rec["t"])
            except ValueError:
                return {"ok": False, "reasons": [f"record {i}: time {rec['t']!r} is not numeric"], "temporal_trust": "n/a",
                        "chain_len": len(self.records)}
        if trusted_pubs is not None and self.records[0].get("pub") not in trusted_pubs:
            reasons.append("record 0: sealing key not in trusted_pubs (identity NOT established)")
        if any(r.get("ephemeral_key") for r in self.records):
            if trusted_pubs is not None:
                reasons.append("a seal used an EPHEMERAL key: integrity only, identity not provable")
        for i, rec in enumerate(self.records):
            odd = sorted(str(k) for k in rec if k not in _RECORD_FIELDS)
            if odd:
                reasons.append(f"record {i}: field not in the closed record: {odd!r}"[:240])
            odd = _odd_values(rec)
            if odd:
                reasons.append(f"record {i}: value not of the closed record: {odd!r}")
        legacy = [i for i, rec in enumerate(self.records) if _legacy_ts_source(rec)]
        respelled = [i for i, rec in enumerate(self.records) if _token_respelled(rec)]
        unchecked: List[int] = []
        for i, rec in enumerate(self.records):
            if rec["alg"] not in REGISTRY:
                reasons.append(f"record {i}: unknown algorithm {rec['alg']}")
                continue
            if rec.get("hash", DEFAULT_HASH) not in HASHES:
                reasons.append(f"record {i}: unknown hash {rec.get('hash')}")
                continue
            good = REGISTRY[rec["alg"]]["verify"](rec["pub"], rec["sig"], self._msg(i, rec, rec.get("hash", DEFAULT_HASH)))
            if good is None:
                unchecked.append(i)
                reasons.append(f"record {i}: signature not checked here (no library for {rec['alg']}: pip install 'cryptography>=48')")
            elif not good:
                reasons.append(f"record {i}: invalid signature (chain tampered)")
        if timestamp_trust_fn is not None:
            attested = True
            for i, rec in enumerate(self.records):
                if not timestamp_trust_fn(rec):
                    reasons.append(f"record {i}: time t={rec['t']} NOT attested by a trusted source (ts_source={rec.get('ts_source')})")
                    attested = False
            temporal = "verified" if attested else "NOT verified — the temporal oracle refused one or more timestamps"
        else:
            temporal = "ASSUMED — timestamps not verified: inject timestamp_trust_fn (RFC 3161 / OTS) in production"
            if len(self.records) > 1:
                reasons.append("renewal chain: 'renewed before the algorithm broke' rests on UNVERIFIED timestamps (inject timestamp_trust_fn)")
        times = [float(r["t"]) for r in self.records]
        exact = [_exact_gen_time(r) for r in self.records]   # spec/TIME_ANCHOR.md §3 (0.13.0): genTime is the authority
        for i in range(1, len(times)):
            pair = (exact[i - 1], exact[i])
            if (pair[1] < pair[0]) if None not in pair else (times[i] < times[i - 1]):
                reasons.append(f"record {i}: timestamp not monotonic")
        last = len(self.records) - 1
        if not policy.trusted_at(self.records[last]["alg"], now):
            reasons.append(f"outer seal (record {last}, {self.records[last]['alg']}) uses an algorithm broken at now={now}")
        if not policy.trusted_at(self.records[last].get("hash", DEFAULT_HASH), now):
            reasons.append(f"outer seal (record {last}) uses a hash ({self.records[last].get('hash')}) broken at now={now}")
        for i in range(last):
            if not policy.trusted_at(self.records[i]["alg"], times[i + 1]):
                reasons.append(f"record {i} ({self.records[i]['alg']}) renewed too late (algorithm already broken)")
            if not policy.trusted_at(self.records[i].get("hash", DEFAULT_HASH), times[i + 1]):
                reasons.append(f"record {i} (hash {self.records[i].get('hash', DEFAULT_HASH)}) renewed too late (hash already broken)")
        unpoliced = sorted({r["alg"] for r in self.records if r["alg"] not in policy.broken_after} |
                           {r.get("hash", DEFAULT_HASH) for r in self.records if r.get("hash", DEFAULT_HASH) not in policy.broken_after})
        return {"ok": not reasons, "reasons": reasons, "chain_len": len(self.records),
                **({"signatures_not_checked": unchecked} if unchecked else {}),
                **({"legacy_ts_source": legacy} if legacy else {}),
                **({"token_b64_not_canonical": respelled} if respelled else {}),
                "algorithms": [r["alg"] for r in self.records], "temporal_trust": temporal,
                "policy_note": ("every algorithm has an expiry in the policy" if not unpoliced else
                                f"no expiry in the policy for {unpoliced}: their trust is NOT bounded in time")}

    def renewal_due(self, now: float, policy: Optional[AlgorithmPolicy] = None, margin: float = 0.0) -> Dict:
        policy = policy or AlgorithmPolicy.nist_ir_8547()
        outer = self.records[-1]["alg"] if self.records else None
        outer_hash = self.records[-1].get("hash", DEFAULT_HASH) if self.records else None
        bs = [b for b in (policy.broken_after.get(outer) if outer else None, policy.broken_after.get(outer_hash) if outer_hash else None) if b is not None]
        if not bs:
            return {"due": False, "outer_alg": outer, "outer_hash": outer_hash, "reason": "neither the outer signature nor its hash has an expiry in the policy: renewal horizon UNKNOWN"}
        b = min(bs)
        return {"due": bool((now + margin) >= b), "outer_alg": outer, "outer_hash": outer_hash, "breaks_at": b}

    def to_dict(self) -> Dict:
        return {"evidence_digest": self.evidence_digest, "records": self.records, "format": "CRA-LTA-1",
                "spec_ref": "RFC 4998 ERS / eIDAS LTA (open implementation, not a certified ERS)"}

    @classmethod
    def from_dict(cls, d: Dict) -> "LongTermEvidence":
        """ValueError for a field or a format this package does not know (spec/SEAL_ALGORITHMS.md §6)"""
        odd = sorted(str(k) for k in d if k not in ("evidence_digest", "format", "records", "spec_ref"))
        if odd or d.get("format", "CRA-LTA-1") != "CRA-LTA-1":
            raise ValueError(f"not a CRA-LTA-1 seal: format {d.get('format')!r}, unknown fields {odd!r}"[:240])
        return cls(evidence_digest=d["evidence_digest"], records=list(d.get("records", [])))
