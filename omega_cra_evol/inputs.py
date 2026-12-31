# SPDX-License-Identifier: AGPL-3.0-or-later
"""The inputs a result of `cra` rests on: the member `inputs`, format cra-inputs/1 (spec/INPUTS.md). The command starts a
recording; what reads a file (ledger.read_regular, Ledger) notes the bytes it read, so a digest is never of a second reading."""
from __future__ import annotations

# The names other code may import from this module (provisional tier of API.md: typed, may change in a minor
# release with a changelog note). Everything else here is private. tests/test_api_surface.py keeps the list.
__all__ = [
    "FLAGS", "FORMAT", "INPUTS", "check_inputs",
]

import contextlib
import hashlib
import re
from typing import Any, Dict, Iterable, Iterator, List, Optional, Set

from . import __version__

FORMAT = "cra-inputs/1"
_TOOL = "omega-cra-evol"
_LEDGERS = ("--ledger", "ledger_file")
_KEY_FILES = ("--key", "--tip-key", "--seal-key", "--aws-creds-file")
_PINNED = ("--log-pubkey", "--sealer-pubkey")
FLAGS = ("--allow-nonconformant", "--allow-not-in-sbom", "--allow-overdue", "--assert-source", "--exploited", "--incident", "--no-store-source",
         "--print-imprint", "--require-sources", "--strict", "--transitive")
# what the command finds by itself: how its path ends -> its name
_FOUND = ((".sig.json", "pack_signature"), (".tip.json", "signed_tip"))
_FEEDS = ("cisa_kev", "enisa_euvd", "osv")
_FILES = _LEDGERS + ("--from-cyclonedx", "--from-spdx", "--vex", "--fields", "--previous", "--report", "--filing", "--trust-store", "--tsa-cert",
                     "--renew", "--drop", "--evidence", "--evidence TOKEN", "drop", "envelope", "file", "pack", "sbom", "pack_signature",
                     "signed_tip", "source_document")
INPUTS = _FILES + _FEEDS + ("--installed", "--aws-kms-key-id") + _KEY_FILES + _PINNED
_HEX64, _PUBLIC = re.compile(r"[0-9a-f]{64}"), re.compile(r"[0-9a-f]{64}|[0-9a-f]{4098}")
# a version and the name of a package: never a path, a space or a line end
_VERSION, _NAME = re.compile(r"[0-9A-Za-z.+!-]{1,64}"), re.compile(r"[^\x00-\x20\x7f/\\]{1,255}")


class Recorder:
    def __init__(self, files: Dict[str, List[str]], flags: Iterable[str]) -> None:
        """files: the paths given on the command line -> the inputs they are"""
        self._files, self._flags = files, sorted(flags)
        self._rows: List[Dict[str, Any]] = []
        self._seen: Dict[Any, str] = {}      # (input, path) -> the digest of the last whole reading
        self._secrets: List[bytes] = []
        self._own: Set[Any] = set()          # (path, digest) of the ledger as this run left it

    def _names(self, path: str) -> List[str]:
        given = self._files.get(path)
        if given:
            return given
        return [next((name for end, name in _FOUND if path.endswith(end)), "source_document" if _in_sources(path) else "ledger_file")]

    def found(self, path: Any, name: str) -> None:
        """a file the command finds by itself, named by who looks for it: a ledger called x.tip.json is not a signed tip"""
        self._files.setdefault(str(path), [name])

    def digest(self, path: Any, sha256: str, size: int, whole: bool = True) -> None:
        """the bytes read from `path`"""
        path = str(path)
        for name in self._names(path):
            row: Dict[str, Any] = {"input": name, "sha256": sha256, "size_bytes": size}
            if not whole:
                row["partial"] = True
            else:
                before = self._seen.get((name, path), sha256)
                self._seen[name, path] = sha256
                if (path, sha256) in self._own:
                    continue
                if before != sha256:
                    row["changed"] = True
                elif any(r["input"] == name and r.get("sha256") == sha256 for r in self._rows):
                    continue
            self._rows.append(row)

    def own(self, path: Any, sha256: str) -> None:
        """what this run itself has just made of the ledger at `path`: the next reading of it is no change"""
        self._own.add((str(path), sha256))
        for name in self._names(str(path)):
            self._seen[name, str(path)] = sha256

    def data(self, name: str, raw: bytes, distribution: Optional[str] = None) -> None:
        """bytes that are not of a file given by its path: the answer of a feed, the metadata of an installed package"""
        self._rows.append({"input": name, "sha256": hashlib.sha256(raw).hexdigest(), "size_bytes": len(raw),
                   **({} if distribution is None else {"distribution": distribution})})

    def key(self, name: str, public_key: str) -> None:
        self._rows.append({"input": name, "public_key": public_key})

    def withheld(self, name: str) -> None:
        self._rows.append({"input": name, "withheld": "secret"})

    def pinned(self, name: str, given: Iterable[str], found: Iterable[Any]) -> None:
        """the keys given to pin, and those of what was read: one that is not among them may be a seed put in its place"""
        there = list(found)
        for k in given:
            self._rows.append({"input": name, "public_key": k} if k in there else {"input": name, "withheld": "unmatched"})

    def secret(self, raw: bytes) -> None:
        self._secrets.append(raw)

    def _of_a_secret(self, r: Dict[str, Any]) -> bool:
        """the bytes of a secret, or their beginning: a key file given as the ledger too is read up to its first line"""
        n = r.get("size_bytes")
        return bool(n) and any(len(s) >= n and hashlib.sha256(s[:n]).hexdigest() == r["sha256"] for s in self._secrets)

    def report(self, ledger: bool = True) -> Dict[str, Any]:
        """the member `inputs`; ledger=False: for a record of the ledger, whose prev_hash names the ledger already"""
        read: List[Dict[str, Any]] = []
        for r in self._rows:
            if self._of_a_secret(r):
                r = {"input": r["input"], "withheld": "secret"}
            if (ledger or r["input"] not in _LEDGERS) and r not in read:
                read.append(dict(r))
        return {"format": FORMAT, "tool": _TOOL, "tool_version": __version__, "read": read, "flags": list(self._flags)}


def _in_sources(path: str) -> bool:
    return re.search(r"\.sources[/\\][0-9a-f]{64}\.json\Z", path) is not None


_current: Optional[Recorder] = None      # of the process, as the command line it belongs to


def current() -> Optional[Recorder]:
    return _current


@contextlib.contextmanager
def recording(recorder: Optional[Recorder]) -> Iterator[None]:
    global _current
    before, _current = _current, recorder
    try:
        yield
    finally:
        _current = before


def _row_problem(r: Any) -> Optional[str]:
    if not isinstance(r, dict):
        return "not an object"
    name, keys = r.get("input"), set(r) - {"input"}
    if type(name) is not str or name not in INPUTS:
        return "input is not one of INPUTS"
    if name in _KEY_FILES + _PINNED + ("--aws-kms-key-id",) and "sha256" in keys:
        return "the digest of a key file"
    if keys == {"withheld"}:
        why = "unmatched" if name in _PINNED else "secret"
        return None if r["withheld"] == why else f"withheld is not \"{why}\""
    if keys == {"public_key"}:
        return None if type(r["public_key"]) is str and _PUBLIC.fullmatch(r["public_key"]) else "public_key is not 64 or 4098 lower-case hex"
    if not {"sha256", "size_bytes"} <= keys <= {"sha256", "size_bytes", "distribution", "partial", "changed"}:
        return "keys that are not of a row"
    if type(r["sha256"]) is not str or not _HEX64.fullmatch(r["sha256"]):
        return "sha256 is not 64 lower-case hex"
    if type(r["size_bytes"]) is not int or not 0 <= r["size_bytes"] <= 2 ** 53 - 1:
        return "size_bytes is not a count"
    if ("distribution" in keys) != (name == "--installed") or (name == "--installed" and (type(r["distribution"]) is not str or not _NAME.fullmatch(r["distribution"]))):
        return "distribution goes with --installed, a name"
    if any(k in keys and r[k] is not True for k in ("partial", "changed")):
        return "partial and changed are true or absent"
    return None


def check_inputs(value: Any) -> List[str]:
    """Why `value` is not a member `inputs` of cra-inputs/1 (spec/INPUTS.md §2); [] when it is one."""
    if not isinstance(value, dict) or set(value) != {"format", "tool", "tool_version", "read", "flags"}:
        return ["inputs: an object with the keys format, tool, tool_version, read, flags and no other"]
    out = []
    if value["format"] != FORMAT:
        out.append(f"format is not {FORMAT}")
    if value["tool"] != _TOOL or type(value["tool_version"]) is not str or not _VERSION.fullmatch(value["tool_version"]):
        out.append(f"tool is not {_TOOL} with its version")
    flags = value["flags"]
    if type(flags) is not list or any(type(f) is not str or f not in FLAGS for f in flags) or flags != sorted(set(flags)):
        out.append("flags: names of FLAGS, sorted, once each")
    if type(value["read"]) is not list:
        return out + ["read is not a list"]
    for i, r in enumerate(value["read"]):
        why = _row_problem(r)
        if why is None and r in value["read"][:i]:
            why = "given twice"
        if why:
            out.append(f"read[{i}]: {why}")
    return out
