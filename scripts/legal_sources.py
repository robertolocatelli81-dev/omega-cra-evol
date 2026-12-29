#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""The state of the law and of ENISA's documents this work was read against (spec/LEGAL_BASIS.md). Python standard library only.

  check     ask CELLAR (the Publications Office of the EU) which acts amend, correct, complete, implement or propose to amend
            Regulation (EU) 2024/2847, and read the version or date line of the pages in PAGES; compare with what is written
            here. Exit 0 = as recorded, 1 = something moved (each difference printed), 2 = nothing moved in what was read,
            but a source could not be read or its line was not found.

It names what moved and changes nothing: reading it, and updating spec/LEGAL_BASIS.md and this file, is a person's work.
Not asked here: the CEN-CENELEC database of standards, whose robots.txt forbids every automated reader (read by hand), and the
PDF files behind the Commission's pages, under a path its robots.txt forbids. ENISA asks for 10 seconds between two pages."""
from __future__ import annotations

import http.client
import json
import os
import re
import sys
import time
from html.parser import HTMLParser
from typing import Any, Callable, Dict, List, Optional, Set, Tuple
from urllib.parse import urlencode

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from srp_glossary import fetch  # noqa: E402

READ_ON = "2026-12-29"
SPARQL = "https://publications.europa.eu/webapi/rdf/sparql"
_CDM = "http://publications.europa.eu/ontology/cdm#"
QUERY = ('PREFIX cdm: <%s> SELECT DISTINCT ?p ?c WHERE { ?r cdm:resource_legal_id_celex '
         '"32024R2847"^^<http://www.w3.org/2001/XMLSchema#string> . ?w ?p ?r . ?w cdm:resource_legal_id_celex ?c }' % _CDM)
# relation of CELLAR -> the acts recorded. "cites" is left out: whoever quotes the Regulation is not a change of it
CELLAR: Dict[str, Tuple[str, ...]] = {
    "resource_legal_amends_resource_legal": ("32025R0327",),
    "resource_legal_corrects_resource_legal": tuple("32024R2847R(%02d)" % n for n in range(1, 9)),
    "resource_legal_proposes_to_amend_resource_legal": ("52026PC0590",),
    "resource_legal_completes_resource_legal": ("32025R1535", "32026R0881"),
    "resource_legal_based_on_resource_legal": ("32025R1535", "32025R2392", "32026R0881", "52026IP0022", "52026XC06013"),
    "act_consolidated_consolidates_resource_legal": ("02020L1828-20280920", "02024R2847-20241120"),
}
IGNORED = ("work_cites_work", "work_related_to_work", "act_consolidated_based_on_resource_legal")
_ENISA = ("https://www.enisa.europa.eu/topics/product-security/vulnerability-services/eu-incident-response-and-cyber-crisis-management/"
          "single-reporting-platform-srp")
_EC = "https://digital-strategy.ec.europa.eu/en/"
# id -> (address, the line looked for in the text of the page, what it said)
PAGES: Dict[str, Tuple[str, str, str]] = {
    "SRP version": (_ENISA, r"CRA SRP was upgraded to version ([0-9.]*[0-9])", "1.6"),
    "SRP FAQ": (_ENISA + "/frequently-asked-questions", r"Updated: ([0-9]{1,2} [A-Z][a-z]+ [0-9]{4})", "17 November 2026"),
    "SRP user manual": (_ENISA + "/cra-srp-ar-user-manual", r"Last updated: ([0-9]{1,2} [A-Z][a-z]+ [0-9]{4} - version [0-9.]*[0-9])", "15 December 2026 - version 1.6"),
    "Commission FAQ on conformity assessment": (
        _EC + "library/frequently-asked-questions-implementation-conformity-assessment-regime-under-cyber-resilience-act",
        r"Last update ([0-9]{1,2} [A-Z][a-z]+ [0-9]{4})", "11 December 2026"),
}
CRAWL_DELAY = 10.0


class _Text(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.parts: List[str] = []

    def handle_data(self, data: str) -> None:
        self.parts.append(data)


def page_line(html: str, pattern: str) -> Optional[str]:
    p = _Text()
    p.feed(html)
    p.close()
    m = re.search(pattern, " ".join(" ".join(p.parts).split()))
    return m.group(1) if m else None


def cellar_state(answer: str) -> Dict[str, Set[str]]:
    """relation -> CELEX numbers, of a SPARQL JSON answer; ValueError when it is not one or is empty"""
    out: Dict[str, Set[str]] = {}
    try:
        for b in json.loads(answer)["results"]["bindings"]:
            out.setdefault(b["p"]["value"].replace(_CDM, ""), set()).add(b["c"]["value"])
    except (KeyError, TypeError, AttributeError) as e:
        raise ValueError(f"not a SPARQL answer: {type(e).__name__} {e}") from None
    if not out:
        raise ValueError("CELLAR knows no act related to the Regulation: the question or the service is broken")
    return out


def check(get: Callable[[str], str] = fetch, out: Any = None, wait: Callable[[float], None] = time.sleep) -> int:
    say = lambda s: print(s, file=out or sys.stdout)   # noqa: E731
    moved, unread = 0, 0
    try:
        state = cellar_state(get(SPARQL + "?" + urlencode({"query": QUERY, "format": "application/sparql-results+json"})))
    except (OSError, http.client.HTTPException, ValueError) as e:       # URLError is an OSError
        unread += 1
        say(f"NOT READ: CELLAR: {e}")
    else:
        for rel in sorted((set(state) | set(CELLAR)) - set(IGNORED)):
            new, gone = sorted(state.get(rel, set()) - set(CELLAR.get(rel, ()))), sorted(set(CELLAR.get(rel, ())) - state.get(rel, set()))
            moved += len(new) + len(gone)
            say(f"{'MOVED' if new or gone else 'same '} {rel}: {len(state.get(rel, ()))} acts" + (f", new {new}" if new else "")
                + (f", no longer there {gone}" if gone else ""))
    last = ""
    for name, (url, pattern, was) in PAGES.items():
        host = url.split("/")[2]
        if host == last:
            wait(CRAWL_DELAY)
        last = host
        try:
            now = page_line(get(url), pattern)
        except (OSError, http.client.HTTPException, ValueError) as e:
            unread += 1
            say(f"NOT READ: {name}: {url}: {e}")
            continue
        if now is None:
            unread += 1
            say(f"NOT FOUND: {name}: no line like {pattern!r} in {url}")
        elif now != was:
            moved += 1
            say(f"MOVED {name}: {was!r} -> {now!r} ({url})")
        else:
            say(f"same  {name}: {now}")
    say(f"recorded on {READ_ON}: {moved} moved, {unread} not read")
    return 1 if moved else 2 if unread else 0


if __name__ == "__main__":
    if sys.argv[1:] != ["check"]:
        print(__doc__)
        sys.exit(2)
    sys.exit(check())
