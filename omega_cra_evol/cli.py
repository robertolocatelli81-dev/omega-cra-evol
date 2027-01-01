# SPDX-License-Identifier: AGPL-3.0-or-later
"""`cra` command line. Exit 0 only on a verified positive outcome: `vuln` exits 1 when an applicable deadline is
overdue, `seal` when the seal does not verify, `notice` when required fields are missing or the glossary refuses a field,
`check-notice` when a drop file does not re-check under the glossary it records, `verify` when authenticity
is FAIL (77 when it could not judge), `obligations` when a support period is below the five-year minimum with no
declared shorter expected use (under one reading of the day, at least) for a product the requirements reach (Art. 69(2)). Exit 74 when the JSON outcome (also the text of `--help` and `--version`) could
not be written whole to stdout (full disk, closed pipe, closed or read-only stdout, a file size limit, also under -u /
PYTHONUNBUFFERED), or what the subcommand promises could not be written: its ledger line, the copy of an ingested
SBOM document, a file (`pack --out`, the `sign` sidecar, the `notice` drop file, the `keygen` seed, the ledger's
signed tip) — whatever the outcome was, with a `receipt not written: <reason>` line on stderr. A stdout that is
non-blocking and full is waited for, as a blocking one (measured on Linux, macOS and Windows). Usage errors exit 2 and
refusals keep their code (`keygen` on an existing seed: 1, one line, no traceback) even when stderr cannot take
their line. What a subcommand records in the ledger is recorded before its outcome is printed. Nothing is ever sent
anywhere except the OSV/KEV/EUVD read-only queries (`feeds`, and `vuln --source cisa_kev|enisa_euvd` unless
--assert-source)."""
from __future__ import annotations

# The names other code may import from this module (provisional tier of API.md: typed, may change in a minor
# release with a changelog note). Everything else here is private. tests/test_api_surface.py keeps the list.
__all__ = [
    "EX_IOERR", "ReceiptNotWritten", "main",
]

import argparse
import base64
import json
import os
import re
import sys
from typing import Any, Dict, Iterable, List, Optional, Set

from . import __version__, inputs
from .applicability import ROLES, STREAMS
from .locker import EvidenceLocker
from .vex import ATTACHMENT_FORMATS, check_file
from .sbom import resolved_components, sbom_from_cyclonedx, sbom_from_installed, sbom_from_spdx
from .signing import keygen, load_key, sign_pack
from .notice_check import check_notice, load_json_object   # a duplicate key in --fields/--previous is refused, never last-wins
from . import srp_submission
from .srp_submission import CSIRT_BASES, CSIRT_STATUSES
from .srp_notice import CURRENT_GLOSSARY, GLOSSARIES, DryRunDrop, SRPNotice, schema, template
from .verify_pack import verify_pack
from .vuln import STATUSES, VulnerabilityRecord
from .longterm import SEAL_COMPOSITE, LongTermEvidence, load_seal_key
from .outputs import OutputNotWritten
from datetime import datetime, timezone


EX_IOERR = 74   # sysexits: the outcome was computed but its receipt could not be written


class ReceiptNotWritten(Exception):
    """stdout refused the receipt (ENOSPC, EPIPE, EBADF, a closed or absent stdout): the exit code becomes 74"""


# A secret typed in place of an argument is not repeated (0.13.2): a run of 40 or more base64 / hex / path characters of
# an argument of this run (an AWS secret key has 40) that names no path, and an AWS access key id, are hidden in stderr
# and in the outcome on stdout, except the values of the options the outcome repeats by contract (_ECHOED).
_ARGV: List[str] = []
_ECHOED_VALUES: List[str] = []
_RUN = re.compile(r"[A-Za-z0-9+/=_.~:\\-]{40,}")
_PART = 20   # characters: shorter ones are also words of the outcome
_LONG = re.compile(r"--[a-z][a-z0-9-]{0,30}")
_AWS_KEY_ID = re.compile(r"(?:AKIA|ASIA)[A-Z0-9]{16}")
_ECHOED = ("--pack-sha3", "--log-pubkey", "--sealer-pubkey", "--token-b64", "--product", "--version", "--id", "--signer-id",
           "--component", "--srp-reference", "--filed-at", "--filed-by", "--source-version", "--divergence-reason",
           "--shorter-use-reason", "--case-reference", "--aws-kms-key-id", "--aws-region", "--installed",
           "--notification-id", "--request-ref", "--platform-version", "--submission")
_ECHOED_COUNT = {"--case-reference": 2, "--installed": sys.maxsize}   # the values each takes; the others one: what follows is an argument of its own


def _set_argv(argv: List[str]) -> None:
    _ARGV[:] = []            # the arguments of this run; of --option=value, the value
    _ECHOED_VALUES[:] = []
    left, plain = 0, False   # plain: after "--" no argument is an option
    for t in map(str, argv):
        plain = plain or t == "--"
        o, eq, v = t.partition("=") if t.startswith("-") and not plain else ("", "", t)
        if o:
            left = _ECHOED_COUNT.get(o, 1) if o in _ECHOED and not eq else 0
            if eq and o in _ECHOED:
                _ECHOED_VALUES.append(v)
        elif left:
            left -= 1
            _ECHOED_VALUES.append(t)
        _ARGV.append(v if eq and _LONG.fullmatch(o) else t)   # with a "-" first and a "=" in it, it may be no option (a PEM, a path after "--")


def _names_a_path(s: str) -> bool:
    """s exists, or has a folder part that exists and is not a root (a secret that starts with "/" names no path) and after it one name,
    or words too short for a secret (one can follow the name of a file: `FOLDER/a.json SECRET`, `FOLDER/a.json,SECRET`)"""
    d, name = os.path.split(s)
    return os.path.exists(s) or (os.path.dirname(d) != d and os.path.isdir(d)   # "": its dirname is itself too
                                 and not (re.search(r"[^\w.+=~-]", name) and _RUN.search("".join(name.split()))))


def _parts(strings: Iterable[str]) -> Set[str]:
    return {s[i:i + _PART] for s in strings for i in range(len(s) - _PART + 1)}


def _hide(text: str, keep: List[str] = ()) -> str:
    # an argument with a run in it, its white space aside (a key in PEM, whose last line may be short; a seed in groups), is hidden whole and
    # in part: an error message cut at its bound (Windows: a longer one), what follows the last "/" taken for a file name
    parts = _parts(t for t in _ARGV if _RUN.search("".join(t.split())) and not _names_a_path(t)) - _parts(keep)
    out, done, start, end = [], 0, 0, -1    # [start, end): the characters of `text` covered by parts that overlap
    for i in range(len(text) - _PART + 1 if parts else 0):
        if text[i:i + _PART] in parts:
            if i > end:
                if end > 0:
                    out += [text[done:start], "<%d characters not repeated>" % (end - start)]
                    done = end
                start = i
            end = i + _PART
    if end > 0:
        out += [text[done:start], "<%d characters not repeated>" % (end - start)]
        done = end
    text = "".join(out) + text[done:]
    return _AWS_KEY_ID.sub("<an AWS access key id, not repeated>", text)


def _refuse_if_argv_holds(*secrets: Any) -> None:
    """A secret this run holds (the key of --key / --tip-key / --seal-key, the AWS credentials) found in one of its arguments (a
    --signer-id, a --product…: recorded as given) refuses the run before anything is written, exit 2, without naming it."""
    forms = set()
    for s in secrets:
        if not s:                 # an empty one is in every argument
            continue
        if isinstance(s, bytes):
            b = base64.b64encode(s).decode().rstrip("=")
            forms |= {s.hex(), s.hex().upper(), b, b.replace("+", "-").replace("/", "_")}
        else:
            forms.add(s)
    for t in _ARGV:   # the value of --key / --tip-key / --aws-creds-file too: a path that holds the secret names it
        if any(f in t for f in forms):
            _say("cra: error: an argument holds the secret of --key, --tip-key, --seal-key or the AWS credentials: refused, nothing written\n")
            raise SystemExit(2)


def _seed_of(key: Any) -> bytes:
    if isinstance(key[0], bytes):   # a composite key (spec/SEAL_ALGORITHMS.md §3)
        return key[0]
    from cryptography.hazmat.primitives import serialization as ser
    return key[0].private_bytes(ser.Encoding.Raw, ser.PrivateFormat.Raw, ser.NoEncryption())


def _aws_secrets(creds: Dict[str, str]) -> List[str]:
    return [creds.get(n) or os.environ.get(n, "") for n in ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN")]


def _p(obj: Any) -> None:
    """print the JSON outcome: every byte to stdout and flushed HERE, before the exit code is chosen, or
    ReceiptNotWritten (exit 74)"""
    rec = inputs.current()
    if rec is not None:
        obj = {**obj, "inputs": rec.report()}
    try:
        _write_all(_hide(json.dumps(obj, indent=1, ensure_ascii=False, sort_keys=True, default=str), _ECHOED_VALUES) + "\n")
    except OSError as e:
        raise ReceiptNotWritten(str(e) or type(e).__name__) from None


def _text_layer_bytes(out: Any, buf: Any, text: str) -> bytes:
    """The bytes Python's own stdout text layer writes for `text` as the first thing written: its encoding (UTF-8 unless
    PYTHONIOENCODING names one) and error handler, "\\n" as os.linesep where the platform translates it (Windows: measured by tests/test_receipt_design_20261013.py), and a byte order mark
    only where that layer puts one — utf-16 / utf-32 only on a stdout seekable at offset 0 (a file; on Windows Python's
    layer puts one on a pipe too, measured 27/11/2026), utf-8-sig on a pipe too, none on a seekable stdout past offset 0 (str.encode would put one on a pipe too)."""
    import codecs
    if os.linesep != "\n":
        text = text.replace("\n", os.linesep)
    # UTF-8 unless PYTHONIOENCODING names another (0.13.2), as the JS, Go and Rust verifiers write: Windows gives a pipe
    # the ANSI code page, where a receipt with a character outside it was exit 74 for a user who set nothing
    # (`receipt not written: 'charmap' codec can't encode character '\u2713'`, CI run 45979434746, Windows, Python 3.9)
    encoding = (out.encoding or "utf-8") if os.environ.get("PYTHONIOENCODING") else "utf-8"
    enc = codecs.getincrementalencoder(encoding)(out.errors or "strict")
    try:
        seekable = buf.seekable()
        at_start = seekable and buf.tell() == 0
    except (OSError, ValueError):
        seekable = at_start = False
    if (seekable and not at_start) or (not seekable and codecs.lookup(encoding).name in ("utf-16", "utf-32")):
        enc.setstate(0)   # no byte order mark
    return enc.encode(text, final=True)


def _wait_writable(buf: Any) -> None:
    """stdout is non-blocking and full: wait until it can take more, as a blocking write would (the reader is slow, not
    gone; one that goes away makes the next write EPIPE). `select` sleeps in the kernel and Python retries it after a
    signal (PEP 475). The descriptor is asked for only here: a byte stream with no descriptor (an io.BytesIO under a
    TextIOWrapper, as pytest's capsys) never blocks. Windows: `select` waits on sockets only (until 0.13.1 a full
    non-blocking pipe there was reported as 74); its equivalent is a short sleep, after which the write is tried again."""
    try:
        fd = buf.fileno()
    except (OSError, ValueError) as e:   # no descriptor
        raise OSError(f"stdout is non-blocking and cannot be waited for: {e}")
    if os.name == "nt":
        import time
        time.sleep(0.01)
        return
    import select
    try:
        select.select([], [fd], [])
    except (OSError, ValueError) as e:   # a descriptor select cannot wait on
        raise OSError(f"stdout is non-blocking and cannot be waited for: {e}")


def _full_pipe_error(e: OSError, buf: Any) -> bool:
    """A full non-blocking pipe as Windows reports it before Python 3.12: OSError ENOSPC, not BlockingIOError. True only
    for that errno on a descriptor that is a pipe (GetFileType FILE_TYPE_PIPE), so a full disk stays the error it is."""
    import errno
    if os.name != "nt" or e.errno != errno.ENOSPC or isinstance(e, BlockingIOError):
        return False
    try:
        import ctypes
        import msvcrt
        return ctypes.windll.kernel32.GetFileType(msvcrt.get_osfhandle(buf.fileno())) == 3   # FILE_TYPE_PIPE
    except (OSError, ValueError, AttributeError):
        return False


def _write_all(text: str) -> None:
    """Write the whole text to stdout and flush it; OSError when it did not all get there. The bytes go to
    `sys.stdout.buffer` in a loop that checks the count: with -u or PYTHONUNBUFFERED that is a raw FileIO whose write()
    can take part of the data (a file size limit, a disk nearly full) and return the count without raising, or return
    None (a full non-blocking pipe) — the text layer above dropped the rest in silence (measured on 0.5.1's first
    commits, 13/10/2026: the verdict's code with the receipt cut). A full non-blocking stdout is waited for, never
    given up on."""
    out = sys.stdout
    if out is None:   # started with fd 1 closed: print() would drop the receipt and say nothing
        raise OSError("stdout is closed")
    try:
        buf = getattr(out, "buffer", None)
        while True:   # whatever the text layer still holds goes first: text the caller wrote and left unflushed, on a full
            try:      # non-blocking stdout, is waited for like the receipt (at e25795e that was exit 74 with nothing written)
                out.flush()
                break
            except BlockingIOError:
                if buf is None:
                    raise
                _wait_writable(buf)
            except OSError as e:
                if buf is None or not _full_pipe_error(e, buf):
                    raise
                _wait_writable(buf)
        if buf is None:   # an in-process text stream (io.StringIO): no bytes below it
            out.write(text)
            out.flush()
            return
        data = memoryview(_text_layer_bytes(out, buf, text))
        # Windows before Python 3.12 reports a full non-blocking pipe as ENOSPC with no count, and a BufferedWriter given
        # more than its buffer can hand part of it to the pipe before raising (retried whole, that part came twice:
        # ap2-evidence-pack, same author, CI run 45561704870). There it is written in pieces of 4096 bytes, under the
        # buffer's 8192: each is copied whole into the buffer or not at all.
        step = 4096 if os.name == "nt" else len(data)
        while data:
            try:
                n = buf.write(data[:step])
                waited = False
            except BlockingIOError as e:   # buffered stdout on a full non-blocking pipe: part of it taken
                n, waited = e.characters_written, True
            except OSError as e:   # Windows before Python 3.12: ENOSPC for that pipe, nothing taken
                if not _full_pipe_error(e, buf):
                    raise
                n, waited = 0, True
            if n is None:   # raw stdout on a full non-blocking pipe: nothing taken
                n, waited = 0, True
            if n < 0 or n > min(len(data), step) or (n == 0 and not waited):
                raise OSError(f"short write: {len(data)} bytes not written")
            data = data[n:]
            if data and waited:
                _wait_writable(buf)
        while True:   # flushed HERE, before the exit code is chosen, not by the interpreter at exit
            try:
                buf.flush()
                return
            except BlockingIOError:
                _wait_writable(buf)
            except OSError as e:
                if not _full_pipe_error(e, buf):
                    raise
                _wait_writable(buf)
    except ValueError as e:   # I/O operation on a closed file, or text the stream cannot encode
        raise OSError(str(e))


def _say(text: str) -> bool:
    """Write `text` to stderr without ever raising; True when it was written. If stderr is full, closed or its reader
    gone, its descriptor is pointed at the null device (so the interpreter's last flush cannot fail again and turn the
    exit code into 120) and the caller's exit code stands."""
    err = sys.stderr
    if err is None:   # started with fd 2 closed
        return False
    try:
        err.write(_hide(text))
        err.flush()
        return True
    except (OSError, ValueError):
        _silence(err)
        return False


def _silence(stream: Any) -> None:
    """point the descriptor BEHIND `stream` at /dev/null so the interpreter's own flush at exit does not fail again on
    what is still buffered (it would print "Exception ignored" and exit 120 instead of 74). The descriptor is the
    stream's own, never a fixed number: with fd 1 closed at start, a file this run opened may hold descriptor 1."""
    try:
        if stream is None:
            return
        fd = stream.fileno()
    except (OSError, ValueError, AttributeError):
        return
    try:
        null = os.open(os.devnull, os.O_WRONLY)
        try:
            os.dup2(null, fd)
        finally:
            os.close(null)
    except OSError:
        pass


def _receipt_lost(reason: str, stdout_failed: bool = True) -> int:
    if stdout_failed:
        _silence(sys.stdout)
    _say(f"receipt not written: {reason}\n")   # stderr refused too: the exit code alone says it
    return EX_IOERR


class _Version(argparse.Action):
    """`--version` prints through the receipt writer: not written whole, the exit is 74 (argparse's own print exited
    120 on a full stdout, "Exception ignored")"""

    def __init__(self, option_strings, version=None, dest=argparse.SUPPRESS, default=argparse.SUPPRESS, help="show program's version number and exit", **kw):
        super().__init__(option_strings=option_strings, dest=dest, default=default, nargs=0, help=help, **kw)
        self.version = version

    def __call__(self, parser, namespace, values, option_string=None):
        formatter = parser._get_formatter()
        formatter.add_text(self.version)
        parser._print_outcome(formatter.format_help())
        parser.exit()


class _Once(argparse._StoreAction):
    """An option with a value is given once: of two, argparse keeps the last and says nothing of the first."""
    def __call__(self, parser: Any, namespace: argparse.Namespace, values: Any, option_string: str | None = None) -> None:
        if option_string is not None:
            if self.dest in parser._given:
                raise argparse.ArgumentError(self, "given more than once")
            parser._given.add(self.dest)
        super().__call__(parser, namespace, values, option_string)


class _Parser(argparse.ArgumentParser):
    """argparse with its output through the writers above. Every message argparse prints (the usage and error lines
    of a usage error, exit 2) goes through `_print_message` to stderr with a write that never raises (argparse's own:
    with stderr full or its reader gone the interpreter's last flush exited 120; with stderr closed the usage went to
    STDOUT, exit 1). `--help` and `--version` print the command's output: not written whole, the exit is 74."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        for action in (None, "store"):   # what add_argument makes, of the groups too
            self.register("action", action, _Once)

    def parse_known_args(self, args: Any = None, namespace: Any = None) -> Any:
        self._given: set[str] = set()
        return super().parse_known_args(args, namespace)

    def _print_outcome(self, text: str) -> None:
        try:
            _write_all(text)
        except OSError as e:
            raise SystemExit(_receipt_lost(str(e) or type(e).__name__))

    def print_help(self, file=None):
        if file is not None:
            return super().print_help(file)
        self._print_outcome(self.format_help())

    def error(self, message: str) -> None:   # a run of 40 or more base64 / hex digits (an AWS secret key: 40) that names no path is not repeated (0.13.2)
        def keep(m: "re.Match[str]") -> str:
            return m.group(0) if _names_a_path(m.group(0)) else "<%d characters not repeated>" % len(m.group(0))
        super().error(_RUN.sub(keep, message))   # the characters of a path too: one is named whole

    def _print_message(self, message, file=None):   # argparse's only writer: error() and exit() print through it
        if not message:
            return
        if file is not None and file is not sys.stdout and file is not sys.stderr:   # a file a caller passed itself
            file.write(message)
        else:
            _say(message)


def _refuse_empty(p: argparse.ArgumentParser, parser: argparse.ArgumentParser, a: argparse.Namespace, where: str) -> None:
    """0.17.0: an option given "" (an unset variable of a script), or "--", which argparse makes a [] on
    some versions of Python (3.9 to 3.11), passed for "not given": what it asks for was left out in silence"""
    for act in parser._actions:
        if isinstance(act, argparse._SubParsersAction):   # `import sbomify`: its options are those of the parser below
            _refuse_empty(p, act.choices[getattr(a, act.dest)], a, f"{where[:-2]} {getattr(a, act.dest)}: ")
        v = getattr(a, act.dest, None) if act.option_strings else None
        if v is not act.default and (act.nargs is None and v == [] or v == "" or isinstance(v, list) and [] in v):
            p.error(f"{where}{act.option_strings[-1]} needs a value (got {'' if v == '' else '--'!r})")


# spec/INPUTS.md: the arguments whose value is the path of a file the command reads; tests/test_inputs_20261231.py has every other argument
# in a list of its own, so that a new one is put in one of the two
_FILE_ARGS = ("ledger", "tip_key", "from_cyclonedx", "from_spdx", "vex", "fields", "previous", "drop", "report", "filing", "file", "sbom", "pack",
              "key", "aws_creds_file", "seal_key", "tsa_cert", "renew", "evidence", "envelope", "trust_store")
_NO_INPUT = ("keygen", "schema", "obligations")      # they read no file and no feed


def _recorder(parser: argparse.ArgumentParser, a: argparse.Namespace) -> inputs.Recorder:
    files: Dict[str, List[str]] = {}
    flags: List[str] = []
    todo = [parser]
    for p in todo:
        for act in p._actions:
            if isinstance(act, argparse._SubParsersAction):
                todo.append(act.choices[getattr(a, act.dest)])
                continue
            name, v = act.option_strings[-1] if act.option_strings else act.dest, getattr(a, act.dest, None)
            if act.nargs == 0 and v is True:
                flags.append(name)
            elif v is not None and act.dest in _FILE_ARGS:
                for x in v if isinstance(v, list) else [v]:
                    for path, n in ((x[1], name), (x[2], name + " TOKEN")) if isinstance(x, list) else ((x, name),):
                        if n not in files.setdefault(path, []):
                            files[path].append(n)
    return inputs.Recorder(files, flags)


def _note_key(name: str, public_key: str) -> None:
    rec = inputs.current()
    if rec is not None:
        rec.key(name, public_key)


def _aws_creds(path: Optional[str]) -> Dict[str, str]:
    from .kms import load_creds_file
    creds = load_creds_file(path) if path else {}
    rec = inputs.current()
    if path and rec is not None:
        rec.withheld("--aws-creds-file")
    return creds


def _load_json(path: str) -> Any:
    from .ledger import parse_line, read_regular   # a regular file within the bound (a FIFO or a device is refused unread); no duplicate key
    return parse_line(read_regular(path).decode("utf-8"))


def _locker(a) -> EvidenceLocker:
    key = load_key(a.tip_key) if getattr(a, "tip_key", None) else None
    if key is not None:
        _refuse_if_argv_holds(_seed_of(key))
        _note_key("--tip-key", key[1])
    return EvidenceLocker(a.ledger, a.product, a.version, tip_key=key, support_period_end=getattr(a, "support_period_end", None))


def _sig_unchecked(reason: Any) -> bool:
    """spec/SEAL_ALGORITHMS.md §5"""
    return re.match(r"record [0-9]+: signature not checked here ", str(reason)) is not None


def _verify_seal(a: argparse.Namespace, p: argparse.ArgumentParser) -> int:
    """spec/TIME_ANCHOR.md §10"""
    from .time_anchor import TimeAnchorNotRun, _pins_pem, make_timestamp_trust_fn
    from .vuln import parse_utc
    if a.pack_sha3 is not None and not re.fullmatch(r"[0-9a-f]{64}", a.pack_sha3):
        p.error("verify-seal: --pack-sha3 must be 64 lower-case hex characters")
    for k in a.sealer_pubkey or []:
        if not re.fullmatch(r"[0-9a-f]{64}|[0-9a-f]{4098}", k):
            p.error("verify-seal: --sealer-pubkey must be 64 lower-case hex characters (Ed25519) or 4098 (composite)")
    if a.tsa_cert is not None:
        try:
            a.tsa_cert = [_pins_pem(a.tsa_cert)]      # read once: every seal is judged under the same pins
        except (ValueError, OSError) as e:
            p.error(f"verify-seal --tsa-cert: {e}")
    try:
        when = parse_utc(a.at) if a.at else datetime.now(timezone.utc)
        now = when.timestamp()
    except (ValueError, TypeError) as e:
        p.error(f"verify-seal --at: {e}")
    if not os.path.isfile(a.ledger):
        _p({"ok": False, "reasons": ["ledger not found or not a regular file"], "seals": []}); return 1
    lk = EvidenceLocker(a.ledger, "", "")       # verification only: nothing is appended
    try:
        lv = lk.verify()
        entries = list(lk.ledger.entries()) if lv["chain_ok"] else []
    except (OSError, ValueError) as e:
        _p({"ok": False, "reasons": [f"ledger unreadable: {str(e)[:300]}"], "seals": []}); return 1
    if not lv["chain_ok"]:
        _p({"ok": False, "ledger": {"chain_ok": False, "failures": [str(x)[:300] for x in (lv.get("failures") or [])[:5]]},
            "reasons": ["the ledger does not verify: no seal evaluated"], "seals": []}); return 1
    last: Dict[str, Any] = {}
    count: Dict[str, int] = {}
    anchored = set()
    for e in entries:
        d = e.get("data") if isinstance(e, dict) else None
        if not isinstance(d, dict):
            continue
        if d.get("kind") == "cra_pack_anchor" and isinstance(d.get("anchored_pack_sha3"), str):
            anchored.add(d["anchored_pack_sha3"])
        if d.get("kind") == "cra_longterm_seal":
            lte = d.get("lte")
            dg = lte.get("evidence_digest") if isinstance(lte, dict) else None
            dg = dg if isinstance(dg, str) else ""
            last[dg], count[dg] = e, count.get(dg, 0) + 1
    ledger = {"chain_ok": True, "entries": lv["entries"]}
    if not last:
        _p({"ok": False, "ledger": ledger, "reasons": ["no seal in this ledger"], "seals": []}); return 1
    if a.pack_sha3 is not None:
        if a.pack_sha3 not in last:
            _p({"ok": False, "ledger": ledger, "reasons": ["no seal of this digest in the ledger"], "seals": []}); return 1
        last = {a.pack_sha3: last[a.pack_sha3]}
    rec = inputs.current()
    if rec is not None:
        first = [e["data"].get("lte") for e in last.values()]
        first = [x["records"][0] for x in first if isinstance(x, dict) and isinstance(x.get("records"), list) and x["records"]]
        rec.pinned("--sealer-pubkey", a.sealer_pubkey or [], [x.get("pub") for x in first if isinstance(x, dict)])
    seals, not_run = [], None
    for dg, e in last.items():
        row: Dict[str, Any] = {"pack_sha3": dg, "ledger_idx": e.get("idx"), "records_in_ledger": count[dg],
                               "anchored_pack": dg in anchored}
        try:
            lte = LongTermEvidence.from_dict(e["data"]["lte"])
            fn = make_timestamp_trust_fn(lte, a.tsa_cert) if a.tsa_cert else None
            v = lte.verify(now=now, timestamp_trust_fn=fn, trusted_pubs=set(a.sealer_pubkey) if a.sealer_pubkey else None)
            if fn is not None:
                v["time_anchor_log"] = fn.log
        except TimeAnchorNotRun as ex:
            not_run = str(ex)[:300]
            v = {"ok": False, "reasons": [f"time anchor not checked here: {not_run}"], "temporal_trust": "not checked"}
            try:     # 18/11/2026: what does not need openssl (signatures, sealer pin, order, policy) is still decided
                rest = lte.verify(now=now, timestamp_trust_fn=None,
                                  trusted_pubs=set(a.sealer_pubkey) if a.sealer_pubkey else None)
            except TimeAnchorNotRun:
                rest = {"ok": True}
            except (ValueError, TypeError, KeyError, AttributeError, RecursionError):
                rest = {"ok": False, "reasons": ["seal record malformed"]}
            # the note verify() adds to every renewal chain checked without an oracle ("rests on UNVERIFIED timestamps")
            # is what "not checked" already says: it is not a failure of the seal
            decided = [x for x in (rest.get("reasons") or []) if not str(x).startswith("renewal chain: ") and not _sig_unchecked(x)]
            decided += [f"record {i}: no RFC 3161 token to verify under --tsa-cert (ts_source={r.get('ts_source')})"
                        for i, r in enumerate(lte.records) if isinstance(r, dict) and r.get("ts_source") != "rfc3161"]
            if decided:
                v["reasons"] += decided
                row["failed_without_openssl"] = True
        except (ValueError, TypeError, KeyError, AttributeError, RecursionError) as ex:
            v = {"ok": False, "reasons": [f"seal record malformed: {type(ex).__name__}: {str(ex)[:200]}"], "temporal_trust": "n/a"}
        row["sealer"] = "pinned" if a.sealer_pubkey else "not pinned"
        row["verify"] = v
        seals.append(row)
    ok = all(s["verify"].get("ok") is True for s in seals)
    failed = [s for s in seals if s["verify"].get("ok") is not True
              and (s.get("failed_without_openssl") or (s["verify"].get("temporal_trust") != "not checked"
                                                       and not all(map(_sig_unchecked, s["verify"]["reasons"]))))]
    for s in seals:
        s.pop("failed_without_openssl", None)
    _p({"ok": ok, "ledger": ledger, "at": when.isoformat(timespec="seconds"), "seals": seals})
    return 0 if ok else (1 if failed else 74)     # a seal that fails on what openssl is not needed for is 1, not 74


def main(argv: List[str] = None) -> int:
    _set_argv(sys.argv[1:] if argv is None else argv)
    try:
        return _main(argv)
    except ReceiptNotWritten as e:
        return _receipt_lost(str(e))
    except OutputNotWritten as e:   # a promised file (pack, sidecar, drop file, seed) could not be written whole
        return _receipt_lost(str(e), stdout_failed=False)
    except Exception:   # a refusal still printed as a traceback (exit 1, as before): through the writer that never raises,
        import traceback   # so a full stderr or one whose reader has gone keeps exit 1 (the interpreter's own print exited 120)
        _say(traceback.format_exc())
        return 1


def _main(argv: List[str] = None) -> int:
    p = _Parser(prog="cra", description="omega-cra-evol: evidence locker for the EU Cyber Resilience Act (SBOM, Art. 14 clock, SRP notices, 10-year seal) — offline-verifiable",
                                allow_abbrev=False)   # `--require-source` is not `--require-sources`: the three independent verifiers refuse it, so does the reference
    p.add_argument("--version", action=_Version, version=f"omega-cra-evol {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    def common(s):
        s.add_argument("--ledger", required=True); s.add_argument("--product", required=True); s.add_argument("--version", dest="version", required=True)
        s.add_argument("--tip-key", help="Ed25519 seed file: sign the chain tip after each append (cryptovalid_tip/1)")
        s.add_argument("--support-period-end", help="ISO-8601 end of the product's support period (retention = 10 years or this, whichever is longer)")

    s = sub.add_parser("keygen", help="generate a key file readable by its owner only (refused where the volume cannot keep it so): an Ed25519 seed, or a composite key for `seal --seal-key`"); s.add_argument("path")
    s.add_argument("--allow-not-private", action="store_true", help="write the seed also on a volume that cannot keep it private (FAT, exFAT, vfat)")
    s.add_argument("--alg", default="ed25519", choices=("ed25519", SEAL_COMPOSITE), help="spec/SEAL_ALGORITHMS.md (default ed25519)")
    s = sub.add_parser("sbom", help="record an SBOM"); common(s)
    s.add_argument("--from-cyclonedx", help="ingest a CycloneDX JSON (Syft, Trivy, cdxgen…)")
    s.add_argument("--from-spdx", help="ingest an SPDX 2.2/2.3 JSON or SPDX 3.0 JSON-LD document (Syft, Yocto, Parlay…)")
    s.add_argument("--installed", nargs="*", help="top-level PyPI names resolved from this environment"); s.add_argument("--transitive", action="store_true")
    s.add_argument("--allow-nonconformant", action="store_true", help="record a CycloneDX or SPDX document that fails its official schema, or whose version has no schema here (marked in source.schema_check, never floor met); default: refuse it (exit 2, nothing recorded)")
    s.add_argument("--no-store-source", action="store_true", help="do not copy the ingested document to <ledger>.sources/ (its SHA-256 is still recorded)")
    s.add_argument("--spec-version", default="1.6", choices=["1.6", "1.7"], help="CycloneDX version of the index export written into the record (default 1.6)")
    s = sub.add_parser("vuln", help="record a vulnerability-handling event"); common(s)
    s.add_argument("--id", required=True); s.add_argument("--aware", required=True, help="awareness instant, ISO-8601 UTC: with --exploited, awareness of the ACTIVE EXPLOITATION (the Art. 14 trigger); with --incident, of the severe incident")
    s.add_argument("--exploited", action="store_true"); s.add_argument("--source", default="manual", choices=["manual", "cisa_kev", "enisa_euvd", "vendor_advisory"])
    s.add_argument("--incident", action="store_true", help="severe incident (Art. 14(3)): final report one month after the 72 h notification")
    s.add_argument("--status", default="aware", choices=list(STATUSES)); s.add_argument("--fix-available", help="ISO-8601 UTC when the corrective measure became available")
    s.add_argument("--ew-sent", help="instant the early warning was submitted (ISO-8601 with zone)")
    s.add_argument("--notified", help="instant the 72 h notification was submitted (ISO-8601 with zone)")
    s.add_argument("--final-sent", help="instant the final report was submitted (ISO-8601 with zone)")
    s.add_argument("--assert-source", action="store_true", help="skip the live KEV/EUVD check for --source cisa_kev/enisa_euvd (recorded as 'asserted:…')")
    s.add_argument("--allow-overdue", action="store_true", help="exit 0 even if an applicable deadline is overdue (default: exit 1)")
    s.add_argument("--component", action="append", metavar="QUERY", help="the affected component, looked up in the last SBOM recorded for this product and version: a purl, NAME or NAME@VERSION (repeatable; spec/RECORD_LINKS.md). No SBOM recorded: exit 2, nothing recorded")
    s.add_argument("--allow-not-in-sbom", action="store_true", help="exit 0 even if a --component is not in the recorded SBOM (default: exit 1; recorded either way with in_sbom false)")
    s.add_argument("--vex", metavar="FILE", help="attach this document to the record, checked for the format --vex-format declares (spec/VEX.md); a document that is not of that format: exit 2, nothing recorded")
    s.add_argument("--vex-format", choices=sorted(ATTACHMENT_FORMATS), help="the format of --vex")
    s = sub.add_parser("vex", help="check a VEX (or CSAF, CycloneDX, SPDX 3) document for its declared format; records nothing",
                       description="Checks one file for the format it is declared to be (spec/VEX.md): openvex = OpenVEX 0.2.0 "
                       "(official schema); cyclonedx-vex / cyclonedx-sbom = a CycloneDX BOM as `cra sbom` checks it (a VEX "
                       "needs a non-empty vulnerabilities array); spdx-3.0 = SPDX 3.0.1 JSON-LD (official schema); csaf-2.0 = "
                       "form only (the CSAF schema is not shipped). Exit 0 with the result, 2 with the reason. VEX statements "
                       "are not compared with a vulnerability record or an SBOM.")
    s.add_argument("file"); s.add_argument("--format", required=True, choices=sorted(ATTACHMENT_FORMATS), dest="vex_format")
    s = sub.add_parser("notice", help="build an SRP-aligned Art. 14 notice (dry-run drop file, never submitted)"); common(s)
    s.add_argument("--stream", default="vulnerability", choices=["vulnerability", "incident"]); s.add_argument("--stage", required=True, choices=["early_warning", "notification", "final_report"])
    s.add_argument("--fields", required=True, help="JSON file with the SRP fields (see `cra schema --template`)"); s.add_argument("--drop", required=True, help="drop folder")
    s.add_argument("--previous", help="JSON file with the previous stage's fields: carried-forward fields are copied from it")
    s.add_argument("--divergence-reason", help="why this notice's awareness differs from the recorded vulnerability event")
    s.add_argument("--strict", action="store_true", help="exit 1 when the notice disagrees with the ledger (ledger_consistency findings: no vulnerability record for its id, deadline already passed, another product version, component not in the recorded SBOM); default: findings are printed, the exit code does not change")
    s = sub.add_parser("check-notice", help="re-check a notice drop file under the glossary it records (and, with --ledger, against its ledger record)")
    s.add_argument("drop", help="the drop file written by `cra notice`"); s.add_argument("--ledger", help="the ledger the notice was recorded in")
    s = sub.add_parser("submission", allow_abbrev=False, help="record what a person did and read on ENISA's portal: a submission, an outage, a request of the CSIRT, a status (spec/SRP_SUBMISSION.md)")
    ssub = s.add_subparsers(dest="event", required=True)
    s = ssub.add_parser("submitted", allow_abbrev=False, help="one stage of a notice was submitted on the portal",
                        description="Records the submission next to the notice, with the deadline of the law (Art. 14: 72 hours from awareness for the "
                        "notification) and the counter of the portal (ENISA FAQ 26: 48 hours from the early warning) side by side. Exit 0 recorded, 1 "
                        "refused (nothing written, the code in the receipt) or, with --strict, recorded with findings. A declaration of the "
                        "manufacturer, not a receipt of ENISA.")
    common(s); s.add_argument("drop", help="the drop file of the notice submitted, recorded in this ledger")
    s.add_argument("--notification-id", required=True, help="the Notification ID the portal shows")
    s.add_argument("--at", required=True, help="the instant of the submission (ISO-8601 with zone)")
    s.add_argument("--role", required=True, choices=list(ROLES))
    s.add_argument("--csirt", required=True, metavar="CC", help="Member State of the CSIRT designated as coordinator chosen on the portal (ISO 3166-1 alpha-2, Greece GR)")
    s.add_argument("--csirt-basis", required=True, choices=list(CSIRT_BASES), help="why that CSIRT (Art. 14(7))")
    s.add_argument("--platform-version", help="the version the portal shows, e.g. 1.6")
    s.add_argument("--portal-counter", help="the due date the portal shows for the next stage (RFC 3339 with Z or an offset)")
    s.add_argument("--strict", action="store_true", help="exit 1 when there are findings (late, another CSIRT than before...); they are recorded and printed either way")
    s = ssub.add_parser("platform-unavailable", allow_abbrev=False, help="the portal could not be used (this moves no deadline)"); common(s)
    s.add_argument("--from", required=True, dest="from_utc"); s.add_argument("--to", dest="to_utc", help="absent: not known, or not over")
    s.add_argument("--csirt-contacted", help="the instant the CSIRT was contacted directly (needs --csirt)"); s.add_argument("--csirt", metavar="CC")
    s = ssub.add_parser("information-request", allow_abbrev=False, help="the CSIRT asked for more information (Art. 14(6))"); common(s)
    s.add_argument("--notification-id", required=True); s.add_argument("--request-ref", required=True, help="a reference of the request (never its text)")
    s.add_argument("--at", required=True, help="when it was received"); s.add_argument("--due", help="the date the CSIRT gave, if any")
    s = ssub.add_parser("information-provided", allow_abbrev=False, help="a request recorded before was answered"); common(s)
    s.add_argument("--notification-id", required=True); s.add_argument("--request-ref", required=True); s.add_argument("--at", required=True)
    s = ssub.add_parser("csirt-status", allow_abbrev=False, help="the portal shows the notification as valid, invalid or closed"); common(s)
    s.add_argument("--notification-id", required=True); s.add_argument("--status", required=True, choices=list(CSIRT_STATUSES)); s.add_argument("--at", required=True, help="when it was seen")
    s = sub.add_parser("import", help="import Art. 14 notices recorded by another tool (sbomify) as cra-srp/3 notices")
    isub = s.add_subparsers(dest="source_tool", required=True)
    s = isub.add_parser("sbomify", allow_abbrev=False, help="import a report of sbomify's CRA reporting API and its filings",
                        description="Records the vulnerability or incident event once per report, then one notice per filing in "
                        "filed_at order, each written as a cra-srp/3 drop file; keeps the report and filing documents byte for "
                        "byte in <ledger>.sources/<sha256>.json and in the drop folder (sbomify_<sha256>.json), their sha256 "
                        "recorded. Refused with exit 1, nothing written, on: a key or JSON type outside the documents' closed "
                        "shape, a duplicate key, a pair of a snapshot that the mapping does not place, a value that does not "
                        "convert (product type, Member State code, PEC text, a date without offset), a filing recorded before "
                        "2026-10-21T00:00:00Z, a filing its report does not list (or lists differently), a filing already imported. "
                        "Exit 0 once imported (an incomplete notice is recorded as incomplete, see `complete`). If appending to the "
                        "ledger fails midway (e.g. a full disk: exit 74), the records already appended stay (the ledger is append-only), "
                        "the receipt lists them and the filings not recorded, whose drop files are removed. spec/SRP_FIELDS.md, "
                        "\"Importing from sbomify\". The filing data are sbomify's declaration, not a proof of submission.")
    common(s)
    s.add_argument("--report", required=True, help="the JSON of GET /api/v1/compliance/cra-reports/{id}, as received")
    s.add_argument("--filing", required=True, action="append", help="the JSON of GET .../cra-reports/{id}/filings/{filing_id}, as received (repeat for each filing)")
    s.add_argument("--drop-dir", required=True, help="drop folder for the cra-srp/3 files")
    s.add_argument("--source-version", required=True, help="the sbomify version or commit the documents come from (recorded as declared)")
    s = sub.add_parser("bsi-fields", help="say which data fields of BSI TR-03183-2 v2.1.0 an SBOM has and lacks, with the clause of each; writes nothing"); s.add_argument("sbom", help="a CycloneDX or SPDX JSON document")
    s = sub.add_parser("schema", help="print the SRP field schema for a stream, or a fillable template for a stage"); s.add_argument("--stream", default="vulnerability", choices=["vulnerability", "incident"])
    s.add_argument("--template", choices=["early_warning", "notification", "final_report"], help="print {field: \"\"} for the fields of this stage (R/C/O/A), ready for `cra notice --fields`")
    s.add_argument("--glossary", default=CURRENT_GLOSSARY, choices=sorted(GLOSSARIES), help="ENISA glossary snapshot (default: the newest)")
    s = sub.add_parser("pack", help="write the evidence pack and anchor it in the ledger"); common(s); s.add_argument("--out", required=True)
    s = sub.add_parser("sign", help="sign a pack (Ed25519 sidecar) with a seed file or an AWS KMS Ed25519 key (the key never leaves the HSM)"); s.add_argument("pack")
    s.add_argument("--key", help="Ed25519 seed file"); s.add_argument("--signer-id", required=True)
    s.add_argument("--aws-kms-key-id", help="KMS key id/ARN (key spec ECC_NIST_EDWARDS25519); credentials from AWS_* env or --aws-creds-file")
    s.add_argument("--aws-region"); s.add_argument("--aws-creds-file", help="KEY=VALUE file with AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY [/ AWS_SESSION_TOKEN]")
    s = sub.add_parser("seal", help="long-term seal of a pack digest (crypto-agile archive timestamp); --tip-key = the sealing identity"); common(s)
    s.add_argument("--pack-sha3", required=True); s.add_argument("--ts-source", default="asserted", choices=("asserted", "rfc3161", "ots")); s.add_argument("--token-b64", help="RFC 3161 / OTS token, standard base64 (required when --ts-source is not 'asserted'); an RFC 3161 token must stamp the record's anchor imprint (--print-imprint, spec/TIME_ANCHOR.md) and gives the record its time")
    s.add_argument("--print-imprint", action="store_true", help="print the hex digest a TSA must stamp for this seal (spec/TIME_ANCHOR.md §2) and record nothing; needs --seal-key or --tip-key (the sealing key)")
    s.add_argument("--tsa-hash", default="sha256", choices=("sha256", "sha3-256"), help="hash of the imprint for --print-imprint (default sha256: public TSAs refuse sha3-256)")
    s.add_argument("--tsa-cert", action="append", metavar="PEM", help="pin a TSA certificate (or a CA above it): the seal's RFC 3161 tokens are verified against it (signature, TSA, time, binding) and temporal_trust can be 'verified'; with --ts-source rfc3161 only; a token refused under the pin records nothing (exit 1); repeat for several")
    s.add_argument("--seal-key", help="key file that signs the seal, Ed25519 or composite (`keygen --alg`, spec/SEAL_ALGORITHMS.md); default: --tip-key")
    s.add_argument("--renew", help="JSON file with the previous seal (lte dict) to extend the chain")
    s = sub.add_parser("verify-seal", help="verify the long-term seals recorded in a ledger (signatures, order, algorithm policy; with --tsa-cert the RFC 3161 time of every record); records nothing",
                       description="spec/TIME_ANCHOR.md §10. For each sealed digest the last seal record of the ledger is "
                       "verified. Exit 0: the ledger verifies and every evaluated seal is ok; 1: not so, or no seal; 74: the "
                       "time anchor could not be run here (no usable openssl). Without --tsa-cert the times are NOT verified "
                       "(temporal_trust: ASSUMED).")
    s.add_argument("--ledger", required=True); s.add_argument("--pack-sha3", help="only the seal of this digest (64 hex)")
    s.add_argument("--tsa-cert", action="append", metavar="PEM", help="pin a TSA certificate (or a CA above it): every record's RFC 3161 token is verified against it")
    s.add_argument("--sealer-pubkey", action="append", metavar="HEX", help="pin the public key of the first record (who sealed), Ed25519 or composite; repeatable")
    s.add_argument("--at", help="the instant the algorithm policy is evaluated at (ISO-8601 with zone; default: now)")
    s = sub.add_parser("attest", help="sign an in-toto statement (predicate art14-filing v0.1 to v0.3, DSSE, Ed25519) about a notice drop file and its ledger entry",
                       description="Writes a DSSE envelope (payloadType application/vnd.in-toto+json) whose Statement names the drop file's "
                       "bytes (sha256 and sha3_256) and states its stage, glossary, completeness, awareness instant, filing as declared, "
                       "source and ledger entry (spec/art14-filing/v0.1/README.md); v0.2, the default, adds the notice's CVE / EUVD "
                       "identifiers, read from the drop file, and a declared case reference (spec/art14-filing/v0.2/README.md). Refused (exit 1, nothing written) unless the drop file "
                       "is cra-srp/2 (written by `cra notice`) or cra-srp/3 (imported) and `cra check-notice DROP --ledger L` verifies it. "
                       "For cra-srp/2 the source.tool is cra-evidence (the value of a notice built here) and the filing is null unless declared with --filed-at [--srp-reference] "
                       "[--filed-by]; for cra-srp/3 it is the filing its source recorded. The keyid is --signer-id: the name of the key in "
                       "the verifier's trust store. Not a proof of submission to ENISA's platform.")
    s.add_argument("drop", help="the cra-srp/2 or cra-srp/3 drop file"); s.add_argument("--ledger", required=True)
    s.add_argument("--product", help="product id of the predicate: taken from the ledger record when it carries it (cra-evidence 0.8.0 "
                                     "on; a different value is refused), required otherwise")
    s.add_argument("--version", dest="version", help="product version of the predicate (same rule as --product)")
    s.add_argument("--srp-reference", help="cra-srp/2 only, with --filed-at: the SRP reference of the filing, declared")
    s.add_argument("--filed-at", help="cra-srp/2 only: the instant the notice was filed on the SRP, declared (RFC 3339 with zone)")
    s.add_argument("--filed-by", help="cra-srp/2 only, with --filed-at: who filed it, declared")
    s.add_argument("--submission", metavar="NOTIFICATION_ID", help="v0.3: the submission recorded for this notice (`cra submission submitted`) under this Notification ID goes in the statement (spec/art14-filing/v0.3)")
    s.add_argument("--evidence", nargs=3, action="append", metavar=("KIND", "FILE", "TOKEN"), help="v0.3, with --submission: a screenshot, email or pdf you kept, by its fingerprint only, and the RFC 3161 token over its SHA-256 (repeatable). It does not prove that ENISA received anything; the file is not copied anywhere")
    s.add_argument("--format", choices=("dsse", "sigstore-bundle"), default="dsse", help="dsse (default): the bare envelope; sigstore-bundle: the same envelope as cosign 3 reads it, with no entry in a public log (spec/SIGSTORE_BUNDLE.md)")
    s.add_argument("--predicate", choices=("v0.3", "v0.2", "v0.1"),
                   help="v0.3: default with --submission; v0.2 (default without): with the notice's CVE / EUVD identifiers (vulnerabilityIds) and --case-reference; v0.1: "
                        "the v0.1 format of cra-evidence 0.8.0, no identifiers (for a verifier of 0.8.0, or to say nothing about them)")
    s.add_argument("--case-reference", nargs=2, metavar=("ISSUER", "ID"), action="append",
                   help="v0.2: the reference ISSUER (a CSIRT, a CNA, the manufacturer…) gave to the case; declared, never checkable")
    s.add_argument("--key", help="Ed25519 seed file"); s.add_argument("--signer-id", required=True)
    s.add_argument("--aws-kms-key-id", help="KMS key id/ARN (key spec ECC_NIST_EDWARDS25519)")
    s.add_argument("--aws-region"); s.add_argument("--aws-creds-file", help="KEY=VALUE file with AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY [/ AWS_SESSION_TOKEN]")
    s.add_argument("--out", required=True, help="the envelope file to write (e.g. notice.intoto.json)")
    s = sub.add_parser("verify-attestation", help="verify an art14-filing DSSE envelope, bare or in a Sigstore bundle, against a trust store (and, if given, the drop file and the ledger)",
                       description="Exit 0: a signature verifies with a trusted key, the statement and its closed predicate are accepted, and "
                       "every check that could be run passed; 1: refused or not verified (reasons in the receipt); 2: usage (e.g. an "
                       "unreadable trust store). Without --drop the subject's bytes are not compared (drop: not_evaluated); without "
                       "--ledger the receipt says ledger: not_evaluated. Unrecognized Statement fields are listed "
                       "(statement_unrecognized), never refused; signatures that do not verify and unknown keyids are listed; a signature "
                       "without keyid is tried with every key of the trust store. For v0.2, with --drop, the statement's CVE / EUVD identifiers must "
                       "equal the notice's (rule 5); without it they are listed as declared, not checked.")
    s.add_argument("envelope"); s.add_argument("--trust-store", required=True, help="JSON {signer_id: public_key_hex}")
    s.add_argument("--drop", help="the drop file the statement names"); s.add_argument("--ledger", help="the ledger the notice was recorded in")
    s.add_argument("--evidence", action="append", metavar="FILE", help="v0.3: a file whose fingerprint the statement must carry (repeatable)")
    s.add_argument("--tsa-cert", action="append", metavar="PEM", help="v0.3: pin a TSA certificate (or a CA above it): the time-stamp of every piece of evidence is verified against it; without it the time is not verified, and the receipt says so")
    s = sub.add_parser("verify", help="verify a pack offline (exit 0 only if authenticity is not FAIL)"); s.add_argument("pack")
    s.add_argument("--ledger"); s.add_argument("--trust-store", help="JSON {signer_id: public_key_hex}")
    s.add_argument("--log-pubkey", help="trusted public key (hex) of the ledger's signed tip: detects a truncated tail")
    s.add_argument("--require-sources", action="store_true", help="every SBOM source document recorded by hash must be present next to the ledger and match (absence = FAIL)")
    s = sub.add_parser("feeds", help="read-only network checks: OSV positive control, KEV/EUVD exploitation signal for ids"); s.add_argument("ids", nargs="*")
    s = sub.add_parser("obligations", help="which CRA obligations are in force for a role at an instant, and the horizons counted in years "
                                           "(Art. 13(8), 13(9), 13(13), 14, 24(3), 69, 71); never reads the clock, records nothing")
    s.add_argument("--role", default="manufacturer", choices=list(ROLES)); s.add_argument("--stream", default="vulnerability", choices=list(STREAMS))
    s.add_argument("--at", help="the instant evaluated: is the reporting obligation in force then? (ISO-8601 with zone)")
    s.add_argument("--exploitation-aware", help="instant the reporter became aware of the ACTIVE EXPLOITATION (or, with --stream incident, of the "
                                                "severe incident): does the Art. 14 obligation arise? (Commission guidance C/2026/6013 §217, non-binding)")
    s.add_argument("--vulnerability-aware", help="instant the vulnerability itself became known (recorded; it never decides: §217)")
    s.add_argument("--placed-on-market", help="instant the product was placed on the market (the latest placing you know of)")
    s.add_argument("--substantially-modified", help="instant of a substantial modification (Art. 69(2)); whether it is substantial is yours to decide")
    s.add_argument("--support-period-end", help="ISO-8601 end of the support period")
    s.add_argument("--shorter-use-reason", help="why the support period is shorter than five years (Art. 13(8)): recorded, not assessed")
    s.add_argument("--update-issued", help="instant a security update was issued: how long it must stay available (Art. 13(9))")
    for sp_ in sub.choices.values():
        sp_.allow_abbrev = False          # subparsers do not inherit it: `--require-source` must not become `--require-sources`
    a = p.parse_args(argv)
    _refuse_empty(p, sub.choices[a.cmd], a, a.cmd + ": ")
    with inputs.recording(None if a.cmd in _NO_INPUT else _recorder(sub.choices[a.cmd], a)):
        return _run(p, a)


def _run(p: argparse.ArgumentParser, a: argparse.Namespace) -> int:
    if a.cmd == "keygen":
        try:
            if a.allow_not_private:
                _say("keygen: --allow-not-private: on a volume that cannot keep it private the seed is readable by whoever reads the volume\n")
            r = keygen(a.path, a.alg, allow_not_private=a.allow_not_private)
        except FileExistsError:   # the refusal (O_EXCL): an existing key is never overwritten — one line, no traceback
            _say(f"keygen refused: {a.path} already exists (an existing key is never overwritten)\n")
            return 1
        except RuntimeError as e:   # composite, and no ML-DSA here
            _say(f"keygen: {e}\n")
            return 1
        _p(r); return 0
    if a.cmd == "schema":
        if a.template:
            _p(template(a.stream, a.template, a.glossary)); return 0
        _p({"stream": a.stream, "glossary_version": a.glossary, "fields": schema(a.stream, a.glossary)}); return 0
    if a.cmd == "bsi-fields":
        from .bsi_fields import bsi_fields
        try:
            r = bsi_fields(a.sbom)
        except (OSError, ValueError) as e:       # exit 2, one line, as for `cra sbom`
            _say("cra bsi-fields: refused: " + " ".join(str(e).split(" (--allow-nonconformant")[0].split())[:500] + "\n")   # an option of `cra sbom` only
            return 2
        _p(r); return 0 if r["complete"] else 1
    if a.cmd == "sbom":
        lk = _locker(a)
        if sum(1 for x in (a.from_cyclonedx, a.from_spdx, a.installed is not None) if x) > 1:
            p.error("sbom: --from-cyclonedx, --from-spdx and --installed are mutually exclusive")
        if a.allow_nonconformant and not (a.from_cyclonedx or a.from_spdx):
            p.error("sbom: --allow-nonconformant applies only to --from-cyclonedx and --from-spdx")
        src = a.from_cyclonedx or a.from_spdx
        if src:
            # a document refused at ingest (malformed, not conformant, a version without a schema, not JSON): exit 2,
            # one line, nothing written — 1 stays "recorded, floor not met" (CHANGELOG, 0.11.0)
            ingest = sbom_from_cyclonedx if a.from_cyclonedx else sbom_from_spdx
            try:
                rec = ingest(src, a.product, a.version, allow_nonconformant=a.allow_nonconformant)
            except (OSError, ValueError) as e:
                _say("cra sbom: refused, nothing recorded: " + " ".join(str(e).split())[:500] + "\n")
                return 2
        elif a.installed is not None:
            rec = sbom_from_installed(a.product, a.version, a.installed, transitive=a.transitive)
        else:
            p.error("sbom: give --from-cyclonedx, --from-spdx or --installed")
        e = lk.record_sbom(rec, source_path=src, store=not a.no_store_source, spec_version=a.spec_version); n = len(resolved_components(rec))
        _p({"recorded": e["idx"], "components": len(rec.components), "resolved": n, "depth": rec.depth, "floor_met": e["data"]["sbom_floor_met"],
            "source": e["data"].get("source")})
        return 0 if e["data"]["sbom_floor_met"] else 1
    if a.cmd == "vex":
        try:
            checked, _doc = check_file(a.file, a.vex_format)
        except (OSError, ValueError) as e:
            _say(f"cra vex: refused ({a.vex_format}): " + " ".join(str(e).split())[:500] + "\n")
            return 2
        _p(checked); return 0
    if a.cmd == "vuln":
        if bool(a.vex) != bool(a.vex_format):
            p.error("vuln: --vex and --vex-format go together")
        lk = _locker(a)
        source, exploited = a.source, a.exploited
        if a.source in ("cisa_kev", "enisa_euvd"):
            if a.assert_source:
                source = f"asserted:{a.source}"
            else:   # the provenance label is only stored as such when the feed confirms it now
                from .feeds import cisa_kev_ids, euvd_kev_ids, exploitation_signal
                feed = cisa_kev_ids() if a.source == "cisa_kev" else euvd_kev_ids()
                if feed["error"]:
                    _say(f"feed {a.source} unavailable ({feed['error']}): use --assert-source to record an unverified provenance\n"); return 1
                sig = exploitation_signal([a.id], feed if a.source == "cisa_kev" else None, feed if a.source == "enisa_euvd" else None)
                if a.id.upper() not in {k.upper() for k in sig["actively_exploited"]}:
                    _say(f"{a.id} is NOT in {a.source} today: refusing to record that provenance (use --assert-source)\n"); return 1
                exploited = True     # confirmed in a known-exploited catalogue: the clock and the provenance cannot diverge
        rec = VulnerabilityRecord(product_id=a.product, vuln_id=a.id, actively_exploited=exploited, awareness_utc=a.aware,
                                  status=a.status, exploitation_source=source, corrective_available_utc=a.fix_available,
                                  kind=("incident" if a.incident else "vulnerability"), early_warning_sent_utc=a.ew_sent,
                                  notification_sent_utc=a.notified, final_report_sent_utc=a.final_sent)
        att = None
        if a.vex:
            try:
                checked, doc = check_file(a.vex, a.vex_format)
            except (OSError, ValueError) as e:
                _say(f"cra vuln: --vex refused ({a.vex_format}), nothing recorded: " + " ".join(str(e).split())[:500] + "\n")
                return 2
            att = [{"format": a.vex_format, "document": doc}]
        try:
            e = lk.record_vulnerability(rec, attachments=att, components=a.component)
        except ValueError as ex:
            if not a.component:
                raise
            _say("cra vuln: refused, nothing recorded: " + " ".join(str(ex).split())[:500] + "\n")
            return 2
        od = rec.overdue()
        out = {"recorded": e["idx"], "deadlines": rec.deadlines(), "overdue": od}
        absent = []
        if a.component:
            out["affected_components"], out["sbom_record"] = e["data"]["affected_components"], e["data"]["sbom_record"]
            absent = [c["query"] for c in out["affected_components"] if not c["in_sbom"]]
            for q in absent:
                _say(f"cra vuln: warning: {q[:200]} is not in the SBOM recorded at entry {out['sbom_record']['idx']}\n")
        if att:
            out["attachments"] = [{k: v for k, v in x.items() if k != "document"} for x in e["data"]["attachments"]]
            out["attachments"][0]["sha256"] = checked["sha256"]
        _p(out)
        return 0 if ((not od["any_overdue"] or a.allow_overdue) and (not absent or a.allow_not_in_sbom)) else 1
    if a.cmd == "notice":
        lk = _locker(a)
        fields = load_json_object(a.fields)
        prev = load_json_object(a.previous) if a.previous else None
        n = SRPNotice(stream=a.stream, stage=a.stage, fields=fields, previous_fields=prev)   # a new notice: the current glossary only
        lk.bind_notice(n, a.divergence_reason)   # a refused binding writes nothing (no drop file without its record)
        cons = lk.notice_consistency(n)          # spec/RECORD_LINKS.md §2: findings, printed; the record does not change
        r = DryRunDrop(a.drop).prepare(n); lk.record_notice(n, r, divergence_reason=a.divergence_reason)
        for f in cons["findings"]:
            _say(f"cra notice: warning: {f['code']}: {f['detail']}\n")
        _p({**r, "ledger_consistency": cons})
        return 0 if (r["complete"] and not (a.strict and cons["findings"])) else 1
    if a.cmd == "check-notice":
        r = check_notice(a.drop, a.ledger); _p(r)
        return 0 if r["verified"] else 1
    if a.cmd == "submission":
        lk = _locker(a)
        try:
            if a.event == "submitted":
                r = srp_submission.submitted(lk, a.drop, a.notification_id, a.at, a.role, a.csirt, a.csirt_basis, a.platform_version, a.portal_counter)
            elif a.event == "platform-unavailable":
                r = srp_submission.platform_unavailable(lk, a.from_utc, a.to_utc, a.csirt_contacted, a.csirt)
            elif a.event == "information-request":
                r = srp_submission.information_request(lk, a.notification_id, a.request_ref, a.at, a.due)
            elif a.event == "information-provided":
                r = srp_submission.information_provided(lk, a.notification_id, a.request_ref, a.at)
            else:
                r = srp_submission.csirt_status(lk, a.notification_id, a.status, a.at)
        except srp_submission.SubmissionRefused as e:
            _p({"recorded": None, "reasons": [{"code": e.code, "detail": e.detail[:400]}]}); return 1
        except ValueError as e:   # the ledger's reader, before any write: not JSON lines, not UTF-8, a line that is not a chained entry
            _p({"recorded": None, "reasons": [{"code": "ledger_unreadable", "detail": str(e)[:400]}]}); return 1
        for f in r["findings"]:
            _say(f"cra submission: warning: {f['code']}: {f['detail']}\n")
        _p(r)
        return 1 if a.event == "submitted" and a.strict and r["findings"] else 0
    if a.cmd == "import":
        from .sbomify_import import ImportRefused, ImportStopped, run_import
        lk = _locker(a)
        try:
            r = run_import(a.report, a.filing, lk, a.drop_dir, a.source_version)
        except ImportRefused as e:
            _p({"imported": False, "tool": a.source_tool, "reasons": [str(e)], "written": "nothing"}); return 1
        except ImportStopped as e:      # the ledger is append-only: the records appended before the failure stay
            _p({"imported": "partial", "tool": a.source_tool, "reasons": [str(e)[:400]], "event": e.event,
                "recorded": e.recorded, "not_recorded_filings": e.not_recorded,
                "written": "the records listed in `recorded`; the drop files of the filings not recorded were removed: "
                           "import those filings again (with the same --report)"})
            return 74 if isinstance(e.cause, OSError) else 1
        _p(r); return 0
    if a.cmd == "attest":
        import hashlib
        from .art14_attest import AttestRefused, build_statement, sign_envelope
        from .outputs import write_file
        fil = None
        if a.filed_at is not None or a.srp_reference is not None or a.filed_by is not None:
            if a.filed_at is None:
                p.error("attest: --srp-reference / --filed-by need --filed-at")
            fil = {"srp_reference": a.srp_reference or "", "filed_at": a.filed_at, "filed_by": a.filed_by or ""}
        if fil is not None and a.submission is not None:
            p.error("attest: --filed-at says what --submission says: give one")
        if a.evidence is not None and a.submission is None:
            p.error("attest: --evidence needs --submission")
        if a.predicate is not None and (a.predicate == "v0.3") != (a.submission is not None):
            p.error("attest: --predicate v0.3 and --submission go together")
        if a.aws_kms_key_id:
            from .kms import KMSSigner
            if not a.aws_region:
                p.error("attest: --aws-region is required with --aws-kms-key-id")
            creds = _aws_creds(a.aws_creds_file)
            _refuse_if_argv_holds(*_aws_secrets(creds))
            key = KMSSigner(a.aws_kms_key_id, a.aws_region, creds.get("AWS_ACCESS_KEY_ID"), creds.get("AWS_SECRET_ACCESS_KEY"),
                            creds.get("AWS_SESSION_TOKEN")).as_key()
            _note_key("--aws-kms-key-id", key[1])
        elif a.key:
            key = load_key(a.key)
            _refuse_if_argv_holds(_seed_of(key))
            _note_key("--key", key[1])
        else:
            p.error("attest: give --key or --aws-kms-key-id")
        try:
            if a.case_reference is not None and len(a.case_reference) > 1:
                p.error("attest: --case-reference given more than once (a statement carries one case reference)")
            cref = None if a.case_reference is None else {"issuer": a.case_reference[0][0], "id": a.case_reference[0][1]}
            payload = build_statement(a.drop, a.ledger, a.product, a.version, filing=fil,
                                      predicate=a.predicate or ("v0.2" if a.submission is None else "v0.3"), case_reference=cref,
                                      submission=a.submission, evidence=a.evidence)
        except (AttestRefused, ValueError, OSError) as e:
            _p({"attested": False, "reasons": [str(e)[:400]]}); return 1
        env = sign_envelope(payload, key, a.signer_id)
        if a.format == "sigstore-bundle":
            from .sigstore_bundle import write_bundle
            env = write_bundle(env, key[1])
        write_file(a.out, json.dumps(env, indent=1, sort_keys=True))   # whole or OutputNotWritten (74)
        _p({"attested": True, "out": a.out, "keyid": a.signer_id, "public_key_hex": key[1],
            "payload_sha256": hashlib.sha256(payload).hexdigest()}); return 0
    if a.cmd == "verify-attestation":
        from .art14_attest import verify_envelope
        from .ledger import load_trust_store, read_regular
        try:
            ts = load_trust_store(read_regular(a.trust_store).decode("utf-8"))
        except (OSError, ValueError, UnicodeDecodeError) as e:
            _say(f"trust store unreadable: {e}\n"); return 2
        if a.tsa_cert is not None:
            from .time_anchor import _pins_pem
            try:
                a.tsa_cert = [_pins_pem(a.tsa_cert)]
            except (ValueError, OSError) as e:
                p.error(f"verify-attestation --tsa-cert: {e}")
        r = verify_envelope(a.envelope, ts, a.drop, a.ledger, a.evidence, a.tsa_cert); _p(r)
        return 0 if r["verified"] else 1
    if a.cmd == "pack":
        lk = _locker(a); pk = lk.evidence_pack(a.out); _p({"pack": a.out, "pack_sha3": pk["pack_sha3"], "verification": pk["verification"]})
        return 0 if pk["verification"]["chain_ok"] else 1
    if a.cmd == "sign":
        if a.aws_kms_key_id:
            from .kms import KMSSigner
            if not a.aws_region:
                p.error("sign: --aws-region is required with --aws-kms-key-id")
            creds = _aws_creds(a.aws_creds_file)
            _refuse_if_argv_holds(*_aws_secrets(creds))
            signer = KMSSigner(a.aws_kms_key_id, a.aws_region, creds.get("AWS_ACCESS_KEY_ID"), creds.get("AWS_SECRET_ACCESS_KEY"), creds.get("AWS_SESSION_TOKEN"))
            _note_key("--aws-kms-key-id", signer.public_key_hex)
            r = sign_pack(a.pack, signer.as_key(), a.signer_id); r["public_key_hex"] = signer.public_key_hex; r["backend"] = "aws-kms"; _p(r); return 0
        if not a.key:
            p.error("sign: give --key or --aws-kms-key-id")
        key = load_key(a.key)
        _refuse_if_argv_holds(_seed_of(key))
        _note_key("--key", key[1])
        _p(sign_pack(a.pack, key, a.signer_id)); return 0
    if a.cmd == "seal":
        alg, key = "ed25519", None
        if a.seal_key is not None:   # before the ledger's folder is made and --renew is read: a refusal writes nothing
            try:
                alg, key = load_seal_key(a.seal_key)
            except (ValueError, OSError, RuntimeError) as e:   # RuntimeError: no ML-DSA here
                p.error(f"seal --seal-key: {e}")
            seed = _seed_of(key)
            # of a composite also its parts: the ML-DSA seed, the ECPrivateKey, the P-384 scalar in it (bytes 39 to 86)
            _refuse_if_argv_holds(seed, *((seed[:32], seed[32:], seed[39:87]) if alg == SEAL_COMPOSITE else ()))
            _note_key("--seal-key", key[1])
        lk = _locker(a)
        prev = _load_json(a.renew) if a.renew is not None else None
        if a.renew is not None and not isinstance(prev, dict):   # null would make a new chain, not a renewal
            raise ValueError("seal --renew: the file is not a seal (a JSON object)")
        if a.seal_key is None:
            key = lk.tip_key
        from .rfc3161_token import TokenRefused
        if a.print_imprint:
            if a.tip_key is None and a.seal_key is None:
                p.error("seal --print-imprint: give --seal-key or --tip-key (the imprint names the sealing key; an ephemeral key is made at seal time)")
            try:
                imp = lk.longterm_anchor_imprint(a.pack_sha3, alg=alg, key=key, previous=prev, tsa_hash=a.tsa_hash)
            except ValueError as e:
                _p({"imprint": None, "reasons": [str(e)[:400]]}); return 1
            _p({"anchor": "cra-lta-time-anchor/1", "tsa_hash": a.tsa_hash, "imprint_hex": imp,
                "request": f"openssl ts -query -digest {imp} -{a.tsa_hash} -cert"}); return 0
        try:
            from .time_anchor import _pins_pem
            if a.tsa_cert is not None:
                a.tsa_cert = [_pins_pem(a.tsa_cert)]
        except ValueError as e:
            p.error(f"seal --tsa-cert: {e}")
        if a.tsa_cert is not None and a.ts_source != "rfc3161":   # NEMESIS 15/11/2026: it recorded the seal, then exit 1
            p.error("seal --tsa-cert: only with --ts-source rfc3161 (an asserted or ots record has no RFC 3161 token to verify)")
        if a.tsa_cert:   # NEMESIS 15/11/2026: check the token against the pin BEFORE anything is recorded (a refused token
            #             was recorded, then exit 1: a retry recorded it twice)
            import copy
            from .longterm import Signer
            from .time_anchor import TimeAnchorNotRun, make_timestamp_trust_fn
            try:
                trial = LongTermEvidence.from_dict(copy.deepcopy(lk._longterm_chain(a.pack_sha3, prev, False).to_dict()))
                trial.seal(Signer(alg, key=key), None, ts_source="rfc3161",
                           token_b64=a.token_b64)
                fn = make_timestamp_trust_fn(trial, a.tsa_cert)
                ok = fn(trial.records[-1])
            except TokenRefused as e:
                _p({"sealed": False, "reasons": [str(e)[:400]]}); return 1
            except ValueError as e:
                _p({"sealed": False, "reasons": [str(e)[:400]]}); return 1
            except TimeAnchorNotRun as e:
                _p({"sealed": False, "reasons": [f"time anchor not checked here, nothing recorded: {str(e)[:300]}"]}); return 74
            if not ok:
                _p({"sealed": False, "reasons": ["the token is refused under the pinned TSA certificates; nothing recorded"],
                    "time_anchor_log": fn.log}); return 1
        try:
            d = lk.seal_longterm(a.pack_sha3, alg=alg, key=key, ts_source=a.ts_source, previous=prev, token_b64=a.token_b64)
        except TokenRefused as e:
            _p({"sealed": False, "reasons": [str(e)[:400]]}); return 1
        lte = LongTermEvidence.from_dict(d)
        fn = None
        if a.tsa_cert:
            from .time_anchor import make_timestamp_trust_fn
            fn = make_timestamp_trust_fn(lte, a.tsa_cert)
        now = datetime.now(timezone.utc).timestamp()
        try:
            v = lte.verify(now=now, timestamp_trust_fn=fn)
        except OSError as e:   # TimeAnchorNotRun: the seal is recorded; the time anchor could not be checked here
            v = lte.verify(now=now)
            _p({"seal": d, "verify": v, "time_anchor_not_run": str(e)[:300]}); return 1
        if fn is not None:
            v["time_anchor_log"] = fn.log
        _p({"seal": d, "verify": v})
        return 0 if v["ok"] else 1
    if a.cmd == "verify-seal":
        return _verify_seal(a, p)
    if a.cmd == "verify":
        for flag, val in (("--ledger", a.ledger), ("--trust-store", a.trust_store), ("--log-pubkey", a.log_pubkey)):
            if val is not None and (val == "" or val.startswith("-")):
                p.error(f"verify: {flag} needs a value (got {val!r})")
        if a.pack.startswith("-"):
            p.error("verify: the pack must be a file path (got a flag-like argument)")
        if a.log_pubkey is not None and not re.fullmatch(r"[0-9a-f]{64}", a.log_pubkey):
            p.error("verify: --log-pubkey must be 64 lower-case hex characters")
        ts = None
        if a.trust_store:
            from .ledger import load_trust_store
            from .ledger import read_regular
            try:   # a regular file within MAX_DOC_BYTES (a FIFO / device is unreadable, never a hang); strict JSON: a duplicate signer_id would make two readers disagree
                ts = load_trust_store(read_regular(a.trust_store).decode("utf-8"))
            except (OSError, ValueError) as e:
                _say(f"trust store unreadable: {e}\n"); return 2
        r = verify_pack(a.pack, a.ledger, ts, a.log_pubkey, require_sources=a.require_sources)
        rec = inputs.current()
        if a.log_pubkey is not None and rec is not None:
            tip_ok = any(x["layer"] == "signed-tip" and x["status"] == "PASS" for x in r["layers"])
            rec.pinned("--log-pubkey", [a.log_pubkey], [a.log_pubkey] if tip_ok else [])
        _p(r)
        # 0 = verified; 77 = NOT ASSESSED (assessed=false: this host or the verifier itself could not judge, and no layer
        # judged against the pack); 1 = a finding against the pack. Since 27/09/2026, as omega-evidence: before, both
        # "the pack is bad" and "the tool is broken" exited 1.
        return 0 if r["ok"] else (77 if r.get("assessed") is False else 1)
    if a.cmd == "feeds":
        from .feeds import cisa_kev_ids, euvd_kev_ids, exploitation_signal, osv_positive_control
        pc = osv_positive_control(); kev = cisa_kev_ids(); eu = euvd_kev_ids()
        out: Dict[str, Any] = {"osv_positive_control": pc, "cisa_kev": {"count": kev["count"], "entries_unreadable": kev.get("entries_unreadable"), "error": kev["error"]},
                               "enisa_euvd": {"count": eu["count"], "entries_unreadable": eu.get("entries_unreadable"), "error": eu["error"]}}
        if a.ids:
            out["signal"] = exploitation_signal(a.ids, kev, eu)
        _p(out)
        return 0 if (pc["ok"] and not kev["error"] and not eu["error"]) else 1
    if a.cmd == "obligations":
        from .applicability import (GUIDANCE_PUBLISHED, art14_obligation, legacy_product_scope, reporting_in_force, retention_until,
                                    support_period, update_available_until)
        if not (a.at or a.exploitation_aware or a.placed_on_market or a.update_issued):
            p.error("obligations: give at least one of --at, --exploitation-aware, --placed-on-market, --update-issued")
        if a.vulnerability_aware and not a.exploitation_aware:
            p.error("obligations: --vulnerability-aware needs --exploitation-aware")
        if (a.substantially_modified or a.shorter_use_reason) and not a.placed_on_market:
            p.error("obligations: --substantially-modified and --shorter-use-reason need --placed-on-market")
        if a.support_period_end and not (a.placed_on_market or a.update_issued):
            p.error("obligations: --support-period-end needs --placed-on-market or --update-issued")
        if a.shorter_use_reason and not a.support_period_end:
            p.error("obligations: --shorter-use-reason needs --support-period-end")
        ob: Dict[str, Any] = {}
        try:   # an instant without a zone, inconsistent instants, a reason for a period that needs none: usage (exit 2, nothing printed)
            if a.at:
                ob["reporting"] = reporting_in_force(a.role, a.at, a.stream)
            if a.exploitation_aware:
                ob["art14_obligation"] = art14_obligation(a.exploitation_aware, a.role, a.stream, a.vulnerability_aware)
                ob["guidance_published"] = GUIDANCE_PUBLISHED     # printed here only: the record's text does not change
            if a.placed_on_market:
                ob["legacy_scope"] = legacy_product_scope(a.placed_on_market, a.substantially_modified)
                ob["retention"] = retention_until(a.placed_on_market, a.support_period_end)
                if a.support_period_end:
                    ob["support_period"] = support_period(a.placed_on_market, a.support_period_end, a.shorter_use_reason)
            if a.update_issued:
                ob["update_availability"] = update_available_until(a.update_issued, a.support_period_end)
            # Art. 69(2): a product placed before 11 December 2027 and not substantially modified from that date is not
            # subject to the requirements (Art. 13 included): its horizons are computed, marked, and never a finding
            lg = ob.get("legacy_scope")
            for k in ("retention", "support_period", "update_availability"):
                if k in ob:
                    ob[k]["requirements_apply"] = lg["requirements_apply"] if lg else None
                    ob[k]["requirements_apply_basis"] = ("Art. 69(2): see legacy_scope" if lg else
                                                         "not known: give --placed-on-market (Art. 69(2))")
        except ValueError as e:
            p.error(f"obligations: {e}")
        _p(ob)
        sp_ = ob.get("support_period", {})
        lg_r = ob.get("legacy_scope", {}).get("readings", {})
        # below the minimum under one reading WHERE THE REQUIREMENTS REACH THE PRODUCT (Art. 69(2)) is a finding: exit 1
        below = any(x["status"] == "below_minimum" and lg_r.get(r, {}).get("requirements_apply") for r, x in sp_.get("readings", {}).items())
        return 1 if below else 0
    return 2


if __name__ == "__main__":
    sys.exit(main())
