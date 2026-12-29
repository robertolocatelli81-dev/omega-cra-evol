# SPDX-License-Identifier: AGPL-3.0-or-later
"""scripts/legal_sources.py, offline: 0 on the recorded state, 1 when an act or a page moves (also when something else could not
be read: a difference seen is not hidden), 2 when a source is not read; it never asks a site that forbids automated readers."""
import io, json, os, re, sys, unittest
from urllib.error import URLError
from urllib.parse import parse_qs, urlparse

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))
import legal_sources as ls  # noqa: E402

LINES = {"SRP version": "<p>On 15 December 2026, the <b>CRA SRP</b> was\n upgraded to version %s. The documentation",
         "SRP FAQ": "<p>Updated:&nbsp;%s</p>", "SRP user manual": "<p>Last updated: %s</p>",
         "Commission FAQ on conformity assessment": "<h5>Last update</h5>\n<p> %s </p>"}


class Drift(unittest.TestCase):
    def setUp(self):
        self.acts = {k: list(v) for k, v in ls.CELLAR.items()}
        self.acts["work_cites_work"] = ["32024R2981"]
        self.pages = {name: LINES[name] % was for name, (_, _, was) in ls.PAGES.items()}
        self.asked, self.events = [], []

    def get(self, url):
        self.asked.append(url)
        self.events.append(url)
        if url.startswith(ls.SPARQL):
            self.assertIn("32024R2847", parse_qs(urlparse(url).query)["query"][0])
            body = self.acts
            if not isinstance(body, dict):
                return body
            return json.dumps({"results": {"bindings": [{"p": {"value": ls._CDM + p}, "c": {"value": c}} for p, cs in body.items() for c in cs]}})
        body = self.pages[next(n for n, p in ls.PAGES.items() if p[0] == url)]
        if isinstance(body, Exception):
            raise body
        return body

    def run_check(self):
        out = io.StringIO()
        return ls.check(self.get, out, lambda s: self.events.append(None) if s == 10 else self.fail(s)), out.getvalue()

    def test_as_recorded(self):
        rc, out = self.run_check()
        self.assertEqual(rc, 0, out)
        self.assertIn("0 moved, 0 not read", out)
        self.assertEqual([i for i, e in enumerate(self.events) if e is None], [2, 4], "10 seconds between two pages of ENISA, no other wait")

    def test_an_act_that_comes_or_goes(self):
        for rel, new in (("resource_legal_corrects_resource_legal", "32024R2847R(09)"), ("resource_legal_repeals_resource_legal", "32030R0001")):
            self.setUp()
            self.acts.setdefault(rel, []).append(new)
            rc, out = self.run_check()
            self.assertEqual(rc, 1)
            self.assertIn(f"MOVED {rel}", out)
            self.assertIn(new, out)
        self.setUp()
        self.acts["resource_legal_amends_resource_legal"] = []
        rc, out = self.run_check()
        self.assertEqual(rc, 1)
        self.assertIn("MOVED resource_legal_amends_resource_legal: 0 acts, no longer there ['32025R0327']", out)
        self.assertIn("1 moved, 0 not read", out)

    def test_a_citation_is_not_a_change(self):
        self.acts["work_cites_work"].append("52027PC0001")
        self.assertEqual(self.run_check()[0], 0)

    def test_each_page(self):
        for name, now in (("SRP version", "1.7"), ("SRP FAQ", "5 January 2027"), ("SRP user manual", "5 January 2027 - version 1.7"),
                          ("Commission FAQ on conformity assessment", "5 January 2027")):
            self.setUp()
            self.pages[name] = LINES[name] % now
            rc, out = self.run_check()
            self.assertEqual(rc, 1, name)
            self.assertIn(repr(now), out)

    def test_not_read_is_2_and_does_not_hide_a_difference(self):
        for bad in (URLError("down"), "<p>maintenance</p>", ValueError("page larger")):
            self.setUp()
            self.pages["SRP FAQ"] = bad
            self.assertEqual(self.run_check()[0], 2, bad)
            self.assertIn("0 moved, 1 not read", self.run_check()[1])
            self.pages["SRP version"] = LINES["SRP version"] % "2.0"
            self.assertEqual(self.run_check()[0], 1, bad)
        for bad in ("<html>", "{}", "[]", '{"results": {"bindings": []}}', '{"results": {"bindings": [{}]}}'):
            self.setUp()
            self.acts = bad
            rc, out = self.run_check()
            self.assertEqual(rc, 2, bad)
            self.assertIn("NOT READ: CELLAR", out)

    def test_never_asks_a_site_that_forbids_it(self):
        self.run_check()
        self.assertEqual({urlparse(u).netloc for u in self.asked},
                         {"publications.europa.eu", "www.enisa.europa.eu", "digital-strategy.ec.europa.eu"})
        for u in self.asked:
            self.assertNotRegex(u, r"cencenelec|cen\.eu|/newsroom/|\.pdf")

    def test_the_legal_basis_says_the_same(self):
        with open(os.path.join(ROOT, "spec", "LEGAL_BASIS.md"), encoding="utf-8") as f:
            text = " ".join(f.read().split())
        last = text[text.index("Re-check of 29/12/2026"):]
        for celex in ("52026PC0590", "R(08)", "32025R0327", "02024R2847-20241120"):
            self.assertIn(celex, last)
        for name, (_, _, was) in ls.PAGES.items():
            self.assertIn(re.sub(r" - version .*", "", was), last, name)


if __name__ == "__main__":
    unittest.main()
