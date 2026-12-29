# SPDX-License-Identifier: AGPL-3.0-or-later
"""The data fields of BSI TR-03183-2 v2.1.0, one by one (spec/BSI_FIELDS.md). Reads one SBOM; writes nothing, decides nothing for `cra sbom`."""
from __future__ import annotations

import re
from typing import Any, Dict, Iterable, List, Optional, Tuple

from .sbom import (_clean, _ld_id, _ld_prop, _ld_type, _load_document, _lst, _SPDX3_PACKAGES, _unwrap, is_spdx_id,
                   is_version_range, sbom_from_cyclonedx, sbom_from_spdx)

__all__ = ["SCHEMA", "bsi_fields"]

SCHEMA = "cra-bsi-tr-03183-2-fields/1"
SCOPE = ("which data fields of BSI TR-03183-2 v2.1.0 are where its section 8.2 puts them: not a statement that the SBOM fulfils the guideline, "
         "nor that a value is true; the CRA does not make the guideline binding")
_LOGICAL, _IDENTIFIED = "logical component (3.2.2)", "identified component (3.2.4)"
_FILE = (_LOGICAL, _IDENTIFIED)
REQUIRED = {"creator": ("5.2.2", ()), "name": ("5.2.2", ()), "version": ("5.2.2", ()), "filename": ("5.2.2", _FILE),
            "dependencies": ("5.2.2", (_IDENTIFIED,)), "dependencies_completeness": ("5.2.2", (_IDENTIFIED,)),
            "distribution_licences": ("5.2.2, 6.1", (_IDENTIFIED,)), "sha512": ("5.2.2", _FILE), "executable": ("5.2.2", _FILE),
            "archive": ("5.2.2", _FILE), "structured": ("5.2.2", _FILE)}
IF_IT_EXISTS = {"source_code_uri": "5.2.4", "deployable_uri": "5.2.4", "other_identifiers": "5.2.4", "original_licences": "5.2.4, 6.1"}
OPTIONAL = {"effective_licence": "5.2.5", "source_code_hash": "5.2.5", "security_txt": "5.2.5"}
_OF_A_REFERENCED = ("creator", "name", "version")            # 3.2.5
_VALUES = {"executable": ("executable", "non-executable"), "archive": ("archive", "no archive"), "structured": ("structured", "unstructured")}

_EMAIL = re.compile(r"[^@\s]+@[^@\s]+")
_URL = re.compile(r"https?://[^/?#\s@:]+[^\s]*", re.IGNORECASE)
_TOKEN, _NAME = re.compile(r"[()]|[^\s()]+"), re.compile(r"[A-Za-z0-9.\-]+")
_REF = re.compile(r"(?:DocumentRef-[A-Za-z0-9.\-]+:)?LicenseRef-[A-Za-z0-9.\-]+")
_SHA512 = re.compile(r"[0-9A-Fa-f]{128}")


def _dicts(v: Any) -> List[Dict[str, Any]]:
    return [x for x in _lst(v) if isinstance(x, dict)]


def _address(emails: Iterable[Any], urls: Iterable[Any]) -> bool:
    return any(_EMAIL.fullmatch(_clean(e)) for e in emails) or any(_URL.fullmatch(_clean(u)) for u in urls)


def _licence(v: Any) -> bool:
    """an SPDX licence expression (SPDX 3.0.1 annex B), one identifier included; one pass, no recursion"""
    depth, operand, after_with, after_id = 0, True, False, False
    for t in _TOKEN.findall(_clean(v)):
        if operand:
            if t == "(" and not after_with:
                depth += 1
                continue
            if not (_NAME.fullmatch(t) if after_with else _REF.fullmatch(t) or is_spdx_id(t) or (t.endswith("+") and is_spdx_id(t[:-1]))):
                return False
            operand, after_with, after_id = False, False, not after_with
        elif t == ")" and depth:
            depth, after_id = depth - 1, False
        elif t in ("AND", "OR") or (t == "WITH" and after_id):
            operand, after_with = True, t == "WITH"
        else:
            return False
    return not operand and not depth


def _version(v: Any) -> bool:
    return bool(_clean(v)) and not is_version_range(_clean(v))


def _filename(v: Any) -> bool:
    return bool(_clean(v)) and not re.search(r"[/\\]", _clean(v))


# ── CycloneDX 1.6 and higher ──────────────────────────────────────────────────────────────
def _cdx_entity(e: Any) -> bool:
    return isinstance(e, dict) and _address([c.get("email") for c in _dicts(e.get("contact"))], _lst(e.get("url")))


def _cdx(d: Dict[str, Any]) -> Tuple[Dict[str, bool], bool, List[Tuple[str, bool, Dict[str, bool]]]]:
    md = d.get("metadata") if isinstance(d.get("metadata"), dict) else {}
    primary = md.get("component") if isinstance(md.get("component"), dict) else None
    stated = {x["ref"] for x in _dicts(d.get("dependencies")) if isinstance(x.get("ref"), str)}
    complete = {r for x in _dicts(d.get("compositions")) if x.get("aggregate") not in (None, "not_specified")
                for k in ("assemblies", "dependencies") for r in _lst(x.get(k)) if isinstance(r, str)}

    def fields(c: Dict[str, Any]) -> Dict[str, bool]:
        refs, ref = _dicts(c.get("externalReferences")), c.get("bom-ref")
        props: Dict[str, set] = {}
        for p in _dicts(c.get("properties")):
            props.setdefault(str(p.get("name")), set()).add(_clean(p.get("value")))

        def prop(name: str) -> str:                          # given twice with different values: no value
            v = props.get("bsi:component:" + name, set())
            return next(iter(v)) if len(v) == 1 else ""

        def ext(kind: str) -> List[Dict[str, Any]]:
            return [r for r in refs if r.get("type") == kind]

        def licences(how: str) -> bool:
            return any(_licence(e.get("expression") or e.get("id")) for x in _dicts(c.get("licenses"))
                       for e in (x, x.get("license")) if isinstance(e, dict) and e.get("acknowledgement") == how)
        return {"creator": _cdx_entity(c.get("manufacturer")), "name": bool(_clean(c.get("name"))), "version": _version(c.get("version")),
                "filename": _filename(prop("filename")),
                "dependencies": isinstance(ref, str) and ref in stated, "dependencies_completeness": isinstance(ref, str) and ref in complete,
                "distribution_licences": licences("concluded"),
                "sha512": any(h.get("alg") == "SHA-512" and _SHA512.fullmatch(_clean(h.get("content"))) for r in ext("distribution") for h in _dicts(r.get("hashes"))),
                **{k: prop(k) in v for k, v in _VALUES.items()},
                "source_code_uri": any(_clean(r.get("url")) for r in ext("source-distribution")),
                "deployable_uri": any(_clean(r.get("url")) for r in ext("distribution")),
                "other_identifiers": bool(_clean(c.get("cpe")) or _clean(c.get("purl")) or _clean((c.get("swid") if isinstance(c.get("swid"), dict) else {}).get("tagId"))),
                "original_licences": licences("declared"), "effective_licence": _licence(prop("effectiveLicense")),
                "source_code_hash": any(_clean(h.get("content")) for r in ext("source-distribution") for h in _dicts(r.get("hashes"))),
                "security_txt": any(_clean(r.get("url")) for r in ext("rfc-9116"))}
    out, stack = [], [*reversed(_dicts(d.get("components"))), *([primary] if primary else [])]
    while stack:
        c = stack.pop()
        referenced = c is not primary and any(r.get("type") == "bom" for r in _dicts(c.get("externalReferences")))
        out.append((f"{_clean(c.get('name'))}@{_clean(c.get('version'))}", referenced, fields(c)))
        stack.extend(reversed(_dicts(c.get("components"))))
    return ({"sbom_creator": _cdx_entity(md.get("manufacturer")), "sbom_timestamp": bool(_clean(md.get("timestamp"))),
             "sbom_uri": bool(_clean(d.get("serialNumber")))}, primary is not None, out)


# ── SPDX 3.0.1 and higher ─────────────────────────────────────────────────────────────────
def _term(v: Any) -> str:
    return v.rsplit("/", 1)[-1] if isinstance(v, str) else ""


def _spdx3(d: Dict[str, Any]) -> Tuple[Dict[str, bool], bool, List[Tuple[str, bool, Dict[str, bool]]]]:
    g = _dicts(d.get("@graph"))
    by_id = {_ld_id(e): e for e in g if _ld_id(e)}
    by_id.update({e["@id"]: e for e in g if isinstance(e.get("@id"), str)})
    rel: Dict[Tuple[str, str], List[Dict[str, Any]]] = {}
    back: Dict[Tuple[str, str], List[Dict[str, Any]]] = {}

    def ids(v: Any) -> List[str]:
        return [x for x in (v if isinstance(v, list) else [v]) if isinstance(x, str)]

    def elements(v: Any) -> List[Dict[str, Any]]:            # by reference, or written in place
        return [by_id[x] if isinstance(x, str) else x for x in (v if isinstance(v, list) else [v]) if isinstance(x, dict) or (isinstance(x, str) and x in by_id)]
    for e in g:
        if _ld_type(e) in ("Relationship", "LifecycleScopedRelationship"):
            t = _term(_ld_prop(e, "relationshipType"))
            for f in ids(_ld_prop(e, "from")):
                rel.setdefault((f, t), []).append(e)
                for to in ids(_ld_prop(e, "to")):
                    back.setdefault((to, t), []).extend(elements(f))

    def agents(v: Any) -> bool:
        ident = [(_term(_ld_prop(i, "externalIdentifierType")), i.get("identifier")) for a in elements(v) for i in _dicts(_ld_prop(a, "externalIdentifier"))]
        return _address([x for t, x in ident if t == "email"], [x for t, x in ident if t in ("urlScheme", "other")])

    def refs(es: List[Dict[str, Any]], kind: str) -> bool:
        return any(_clean(x) for e in es for r in _dicts(_ld_prop(e, "externalRef")) if _term(_ld_prop(r, "externalRefType")) == kind
                   for x in _lst(_ld_prop(r, "locator")))

    def hashes(es: List[Dict[str, Any]]) -> List[Tuple[str, str]]:
        return [(_term(_ld_prop(h, "algorithm")), _clean(_ld_prop(h, "hashValue"))) for e in es for h in _dicts(_ld_prop(e, "verifiedUsing"))]

    def licence(rs: List[Dict[str, Any]]) -> bool:
        return any(_licence(_ld_prop(x, "simplelicensing_licenseExpression")) for r in rs for x in elements(_ld_prop(r, "to"))) or any(
            i.startswith("https://spdx.org/licenses/") and _licence(_term(i)) for r in rs for i in ids(_ld_prop(r, "to")))

    def fields(p: Dict[str, Any]) -> Dict[str, bool]:
        i = _ld_id(p)
        files = [x for r in rel.get((i, "hasDistributionArtifact"), []) for x in elements(_ld_prop(r, "to")) if _ld_type(x) in ("software_File", "File")]
        said = [{_term(x) for x in _lst(_ld_prop(f, "software_additionalPurpose"))} for f in files if "BSI TR-03183-2" in _clean(f.get("comment"))]
        deps = rel.get((i, "dependsOn"), []) + rel.get((i, "contains"), [])
        source = back.get((i, "generates"), [])
        return {"creator": agents(_ld_prop(p, "originatedBy")), "name": bool(_clean(p.get("name"))), "version": _version(_ld_prop(p, "software_packageVersion")),
                "filename": any(_filename(f.get("name")) for f in files),
                "dependencies": bool(deps), "dependencies_completeness": bool(deps) and all(_term(_ld_prop(r, "completeness")) for r in deps),
                "distribution_licences": licence(rel.get((i, "hasConcludedLicense"), [])),
                "sha512": any(a == "sha512" and _SHA512.fullmatch(v) for a, v in hashes(files)),
                "executable": bool(said), "archive": bool(said), "structured": any(len(s & {"container", "firmware"}) == 1 for s in said),
                "source_code_uri": refs(source, "sourceArtifact"), "deployable_uri": refs(files, "binaryArtifact"),
                "other_identifiers": any(_term(_ld_prop(x, "externalIdentifierType")) in ("cpe22", "cpe23", "swid", "packageUrl") and _clean(x.get("identifier"))
                                         for x in _dicts(_ld_prop(p, "externalIdentifier"))),
                "original_licences": licence(rel.get((i, "hasDeclaredLicense"), [])),
                "effective_licence": licence([r for r in rel.get((i, "other"), []) if _clean(r.get("comment")) == "hasEffectiveLicense"]),
                "source_code_hash": any(v for _, v in hashes(source)), "security_txt": refs([p], "securityOther")}
    docs, boms = [e for e in g if _ld_type(e) == "SpdxDocument"], [e for e in g if _ld_type(e) in ("software_Sbom", "Sbom")]
    roots = {i for e in docs + boms for i in ids(_ld_prop(e, "rootElement"))}
    out = []
    for p in g:
        if _ld_type(p) in _SPDX3_PACKAGES:
            referenced = _ld_id(p) not in roots and refs([b for b in back.get((_ld_id(p), "describes"), []) if b in boms], "buildMeta")
            out.append((f"{_clean(p.get('name'))}@{_clean(_ld_prop(p, 'software_packageVersion'))}", referenced, fields(p)))
    info = [c for e in docs for c in elements(_ld_prop(e, "creationInfo"))]
    return ({"sbom_creator": any(agents(_ld_prop(c, "createdBy")) for c in info), "sbom_timestamp": any(_clean(_ld_prop(c, "created")) for c in info),
             "sbom_uri": any(_ld_id(b) for b in boms)}, any(_ld_type(e) in _SPDX3_PACKAGES and _ld_id(e) in roots for e in g), out)


def bsi_fields(path: str, raw: Optional[bytes] = None) -> Dict[str, Any]:
    """The report of spec/BSI_FIELDS.md; ValueError when `cra sbom` would refuse the document."""
    raw, d = _load_document(path, raw)
    inner = d.get("predicate") if isinstance(d, dict) and isinstance(d.get("predicate"), dict) else d
    cdx = isinstance(inner, dict) and inner.get("bomFormat") == "CycloneDX"
    src = (sbom_from_cyclonedx if cdx else sbom_from_spdx)(path, "-", "-", raw).source      # every refusal of `cra sbom`
    minimum, valid = src["bsi_tr_03183_2"]["format_minimum_met"], src["schema_check"].startswith("conformant to")
    out: Dict[str, Any] = {"schema": SCHEMA, "guideline": "BSI TR-03183-2 v2.1.0", "document": {k: src[k] for k in ("format", "spec_version", "schema_check", "sha256")},
                           "format_minimum_met": minimum, "document_valid": valid, "fields": None, "complete": False, "scope": SCOPE}
    if not minimum:
        return out
    of_sbom, primary, comps = (_cdx if cdx else _spdx3)(_unwrap(d, "cyclonedx" if cdx else "spdx")[0])
    required: Dict[str, Any] = {k: {"clause": "5.2.1", "asked": 1, "found": int(of_sbom[k]), "missing": int(not of_sbom[k])} for k in ("sbom_creator", "sbom_timestamp")}
    for k, (clause, free) in REQUIRED.items():
        asked = [(n, f[k]) for n, referenced, f in comps if not referenced or k in _OF_A_REFERENCED]
        lacking = [n[:200] for n, ok in asked if not ok]
        required[k] = {"clause": clause, "asked": len(asked), "found": len(asked) - len(lacking), "missing": len(lacking), "missing_in": lacking[:10],
                       "not_required_for": list(free)}

    def counted(table: Dict[str, str]) -> Dict[str, Any]:
        n = {k: sum(f[k] for _, _, f in comps) for k in table}
        return {k: {"clause": c, "found": n[k], "not_found": len(comps) - n[k]} for k, c in table.items()}
    out["fields"] = {"components": len(comps), "referenced_components": sum(r for _, r, _ in comps), "primary_component": primary, "required": required,
                     "if_it_exists": {"sbom_uri": {"clause": "5.2.3", "found": int(of_sbom["sbom_uri"]), "not_found": int(not of_sbom["sbom_uri"])}, **counted(IF_IT_EXISTS)},
                     "optional": counted(OPTIONAL)}
    out["complete"] = valid and primary and not any(x["missing"] for x in required.values())
    return out
