# SPDX-License-Identifier: AGPL-3.0-or-later
"""A DSSE envelope of `cra attest` as a Sigstore bundle, written and read (spec/SIGSTORE_BUNDLE.md). No public log is ever
contacted: there is no code here that does it."""
from __future__ import annotations

# The names other code may import from this module (provisional tier of API.md: typed, may change in a minor
# release with a changelog note). Everything else here is private. tests/test_api_surface.py keeps the list.
__all__ = ["MEDIA_TYPE", "is_bundle", "read_bundle", "write_bundle"]

import base64
import hashlib
from typing import Any, Dict, List, Optional, Tuple

MEDIA_TYPE = "application/vnd.dev.sigstore.bundle.v0.3+json"
_MEDIA_TYPES = (MEDIA_TYPE, "application/vnd.dev.sigstore.bundle+json;version=0.3")
_SPKI_ED25519 = bytes.fromhex("302a300506032b6570032100")     # RFC 8410 §4: the DER before the 32 bytes of the key
_KEYS = {"": ("mediaType", "verificationMaterial", "dsseEnvelope"),
         "verificationMaterial": ("publicKey", "tlogEntries", "timestampVerificationData"), "publicKey": ("hint",)}


def write_bundle(envelope: Dict[str, Any], public_key_hex: str) -> Dict[str, Any]:
    """The envelope of `sign_envelope` in a bundle. Its signature loses the keyid: cosign 3.1.7 refuses a bundle with one."""
    hint = base64.b64encode(hashlib.sha256(_SPKI_ED25519 + bytes.fromhex(public_key_hex)).digest()).decode("ascii")
    return {"mediaType": MEDIA_TYPE, "verificationMaterial": {"publicKey": {"hint": hint}},
            "dsseEnvelope": {**envelope, "signatures": [{"sig": s["sig"]} for s in envelope["signatures"]]}}


def is_bundle(doc: Dict[str, Any]) -> bool:
    return "payload" not in doc and any(k in doc for k in _KEYS[""] + ("dsse_envelope", "messageSignature"))


def read_bundle(doc: Dict[str, Any]) -> Tuple[Optional[Dict[str, Any]], Dict[str, Any], List[Tuple[str, str]]]:
    """(the DSSE envelope or None, what the receipt says of the bundle, why it is refused: [(code, detail)]). Spec §3."""
    info: Dict[str, Any] = {"media_type": None, "hint": None, "not_evaluated": []}
    bad: List[Tuple[str, str]] = []
    mt = doc.get("mediaType")
    if type(mt) is str:
        info["media_type"] = mt[:200]
    if mt not in _MEDIA_TYPES:
        bad.append(("bundle_media_type", f"mediaType {str(mt)[:80]!r} is not {MEDIA_TYPE}"))
    if "messageSignature" in doc:
        bad.append(("bundle_content", "a messageSignature: a bundle of an attestation carries a dsseEnvelope"))
    vm, env = doc.get("verificationMaterial"), doc.get("dsseEnvelope")
    if isinstance(vm, dict) and ("certificate" in vm or "x509CertificateChain" in vm):
        bad.append(("bundle_certificate", "signed under a certificate (keyless): not evaluated here, a trusted public key is needed"))
    pk = vm.get("publicKey") if isinstance(vm, dict) else None
    for where, obj, known in (("", doc, ("messageSignature",)), ("verificationMaterial", vm, ("certificate", "x509CertificateChain")),
                              ("publicKey", pk, ())):
        unknown = sorted(set(obj) - set(_KEYS[where]) - set(known)) if isinstance(obj, dict) else []
        if unknown:
            bad.append(("bundle_unknown_key", f"{where or 'bundle'}: unknown keys {[k[:40] for k in unknown[:5]]}"))
    if bad:
        return None, info, bad
    for ok, what in ((isinstance(env, dict), "dsseEnvelope: an object"), (isinstance(vm, dict), "verificationMaterial: an object"),
                     (isinstance(pk, dict), "verificationMaterial.publicKey: an object")):
        if not ok:
            bad.append(("bundle_malformed", what + " expected"))
    if bad or not isinstance(vm, dict) or not isinstance(pk, dict) or not isinstance(env, dict):
        return None, info, bad
    for k, t in (("tlogEntries", list), ("timestampVerificationData", dict)):
        if k in vm and not isinstance(vm[k], t):
            bad.append(("bundle_malformed", f"verificationMaterial.{k}: {'a list' if t is list else 'an object'} expected"))
        elif vm.get(k):
            info["not_evaluated"].append(k)
    hint = pk.get("hint")
    if "hint" in pk and type(hint) is not str:
        bad.append(("bundle_malformed", "publicKey.hint: a string expected"))
    sigs = env.get("signatures")
    if type(sigs) is list and len(sigs) != 1:
        bad.append(("bundle_signatures", f"{len(sigs)} signatures: a bundle has exactly one"))
    if bad:
        return None, info, bad
    info["hint"] = hint and hint[:200]
    kid = sigs[0].get("keyid") if type(sigs) is list and isinstance(sigs[0], dict) else None
    if kid and hint and kid != hint:
        return None, info, [("bundle_hint", "the keyid of the signature is not the hint of the public key")]
    if kid and hint:      # the hint of the format, not a signer id of the trust store: it narrows nothing here
        env = {**env, "signatures": [{k: v for k, v in sigs[0].items() if k != "keyid"}]}
    return env, info, []
