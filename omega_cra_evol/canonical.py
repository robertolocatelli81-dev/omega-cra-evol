# SPDX-License-Identifier: AGPL-3.0-or-later
"""Canonical JSON and digests shared by every record in this package.

Profile (identical to the cryptovalid acceptance profile, so ledgers written here verify with the cryptovalid
checkers in Python, JS, Go and Rust, by the same author): keys sorted, separators (",", ":"), ASCII-escaped,
NaN/Infinity refused, and NO floats inside hashed content — encoders disagree on floats (Go `1` vs Python `1.0`), so a
float is a bug in the caller, not something to normalise silently. `floatfree()` is the explicit conversion for values
that legitimately arrive as floats (an epoch time, a score): they become exact strings before hashing.

Not RFC 8785 (JCS), nor a subset of it: the bytes are the same as JCS only when every character of every key and
string is in U+0000..U+007E. U+007F and every non-ASCII character are written here as `\\uXXXX` and in JCS as raw UTF-8,
and beyond the BMP the member order differs too (code points here, UTF-16 code units in JCS). Measured in
tests/test_canonical_vs_jcs_20261113.py. The profile is not changed: it would change every recorded digest.
"""
from __future__ import annotations

# The names other code may import from this module (provisional tier of API.md: typed, may change in a minor
# release with a changelog note). Everything else here is private. tests/test_api_surface.py keeps the list.
__all__ = [
    "MAX_DEPTH", "MAX_SAFE_INT", "canonical_bytes", "deep_recursion", "floatfree", "nesting_depth",
    "sha256_hex", "sha3_hex",
]

import hashlib
import json
import threading
from typing import Any, Callable, List


def floatfree(obj: Any) -> Any:
    """Recursively turn every float into its shortest exact repr string (bool/int untouched)."""
    if isinstance(obj, bool):
        return obj
    if isinstance(obj, float):
        if obj != obj or obj in (float("inf"), float("-inf")):
            raise TypeError("canonical: NaN/Infinity cannot become evidence (a computation went wrong upstream)")
        return repr(obj)
    if isinstance(obj, dict):
        for k in obj:
            if not isinstance(k, str):   # {"1": a, 1: b} would collapse to one key: refuse, never alter evidence silently
                raise TypeError(f"canonical: non-string key {k!r} — JSON object keys must be strings")
        return {k: floatfree(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [floatfree(v) for v in obj]
    return obj


MAX_SAFE_INT = 2 ** 53 - 1     # beyond this JS/Go float64 readers change the number → hash divergence across verifiers
MAX_DEPTH = 512                # cryptovalid acceptance profile


def _refuse_floats(obj: Any, path: str = "$", depth: int = 0) -> None:
    """Refuse what the independent verifiers (JS/Go/Rust) would reject or read differently: floats, non-string
    keys, integers beyond ±(2^53−1), lone surrogates, nesting deeper than 512."""
    if depth > MAX_DEPTH:
        raise TypeError(f"canonical: nesting deeper than {MAX_DEPTH} at {path}")
    if isinstance(obj, bool):
        return
    if isinstance(obj, float):
        raise TypeError(f"canonical: float at {path} — hashed content must be float-free (use floatfree())")
    if isinstance(obj, int) and abs(obj) > MAX_SAFE_INT:
        raise TypeError(f"canonical: integer beyond ±2^53−1 at {path} (not portable across verifiers: store it as a string)")
    if isinstance(obj, str):
        try:
            obj.encode("utf-8")
        except UnicodeEncodeError:
            raise TypeError(f"canonical: lone surrogate in string at {path}") from None
        return
    if isinstance(obj, dict):
        for k, v in obj.items():
            if not isinstance(k, str):
                raise TypeError(f"canonical: non-string key {k!r} at {path}")
            _refuse_floats(k, f"{path}.<key>", depth + 1)     # keys are strings too: same surrogate rule
            _refuse_floats(v, f"{path}.{k}", depth + 1)
    elif isinstance(obj, (list, tuple)):
        for i, v in enumerate(obj):
            _refuse_floats(v, f"{path}[{i}]", depth + 1)


class deep_recursion:
    """The profile allows nesting up to 512; CPython's JSON scanner/encoder spend several interpreter frames per
    level once hooks are involved (measured 20/09/2026: parse_line stopped at 332 with the default limit of 1000).
    Raise the limit while (de)serialising a profile-bounded document, restore it after."""
    NEEDED = 8000
    _lock = threading.Lock()
    _inside = 0          # how many are open, in any thread: the limit is one per process, and the last out restores it
    _old = 0

    def __enter__(self) -> "deep_recursion":
        import sys
        with deep_recursion._lock:
            if deep_recursion._inside == 0:
                deep_recursion._old = sys.getrecursionlimit()
                if deep_recursion._old < self.NEEDED:
                    sys.setrecursionlimit(self.NEEDED)
            deep_recursion._inside += 1
        return self

    def __exit__(self, *a: object) -> None:   # None: never suppresses the exception (as False did)
        import sys
        with deep_recursion._lock:
            deep_recursion._inside -= 1
            if deep_recursion._inside == 0:
                sys.setrecursionlimit(deep_recursion._old)


_STACK_LOCK = threading.Lock()


def on_deep_stack(fn: Callable[[], Any]) -> Any:
    """fn() with the limit of deep_recursion, on a thread with 16 MiB of stack. The schema check of a document of 512 levels
    takes 1.2 MB under Python 3.10 (0.9 MB under 3.9): on what a caller has left, the process could end with no answer."""
    out: List[Any] = []

    def run() -> None:
        try:
            out[:] = (fn(), None)
        except BaseException as e:   # raised below, in the caller's thread
            out[:] = (None, e)
    t = threading.Thread(target=run, daemon=True)   # daemon: an interrupted command does not wait for the check
    with deep_recursion():
        with _STACK_LOCK:            # the size is one per process
            old = threading.stack_size(16 << 20)
            try:
                t.start()
                started = True
            except RuntimeError:     # no thread to be had: a limit on processes, an interpreter that is closing
                started = False
            finally:
                threading.stack_size(old)
        if not started:
            return fn()              # on the stack of the caller, as until 0.16.0
        while t.is_alive():          # a join without a timeout cannot be interrupted on Windows before Python 3.13
            t.join(0.2)
    if out[1] is not None:
        raise out[1]
    return out[0]


def nesting_depth(text: str) -> int:
    """Maximum bracket depth of a JSON text, counted outside strings, in linear time — the same pre-scan the JS/Go/Rust
    verifiers run (`jsonNestingDepth`, `NestingDepth`) so that the reference refuses exactly what they refuse."""
    depth = best = 0
    in_str = esc = False
    for ch in text:
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
        elif ch == '"':
            in_str = True
        elif ch in "[{":
            depth += 1
            if depth > best:
                best = depth
        elif ch in "]}":
            depth -= 1
    return best


def canonical_bytes(obj: Any) -> bytes:
    with deep_recursion():
        _refuse_floats(obj)      # it recurses too: outside, 500 levels ended in RecursionError when called 800 calls deep
        return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("utf-8")


def sha256_hex(obj: Any) -> str:
    return hashlib.sha256(canonical_bytes(obj)).hexdigest()


def sha3_hex(obj: Any) -> str:
    return hashlib.sha3_256(canonical_bytes(obj)).hexdigest()
