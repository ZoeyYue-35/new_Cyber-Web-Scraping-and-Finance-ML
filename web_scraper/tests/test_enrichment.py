"""Standard enrichment flow: C0 Wikidata tags, C1 Form 990 (ProPublica), and how
they combine with any starting point. API answers below have the shape of the
real Wikipedia / Wikidata / ProPublica JSON."""
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from openpyxl import load_workbook

from cyber_loss_pipeline.collectors.propublica_990 import ProPublica990Collector, best_filing
from cyber_loss_pipeline.collectors.wikidata_company import WikidataCompanyCollector, compact_entity, tags
from cyber_loss_pipeline.pipeline import run_weekly

ROOT = Path(__file__).parents[1]


def _claim(value):
    return {"rank": "normal", "mainsnak": {"datavalue": {"value": value}}}


ENTITIES = {
    "Q1": {"labels": {"en": {"value": "Acme Health"}},
           "claims": {"P31": [_claim({"id": "Q16917"})], "P17": [_claim({"id": "Q30"})],
                      "P1297": [_claim("12-3456789")]}},
    "Q2": {"labels": {"en": {"value": "Euro Shop"}},
           "claims": {"P31": [_claim({"id": "Q4830453"})], "P17": [_claim({"id": "Q142"})]}},
    "Q3": {"labels": {"en": {"value": "Big Listed"}},
           "claims": {"P31": [_claim({"id": "Q891723"})], "P17": [_claim({"id": "Q30"})],
                      "P414": [_claim({"id": "Q13677"})], "P5531": [_claim("0000837465")]}},
    "Q4": {"labels": {"en": {"value": "2020 Leak"}}, "claims": {"P31": [_claim({"id": "Q1172486"})]}},
}
PAGES = {"query": {
    "redirects": [{"from": "Acme", "to": "Acme Health"}],
    "pages": [
        {"title": "Acme Health", "pageprops": {"wikibase_item": "Q1"}},
        {"title": "Euro Shop", "pageprops": {"wikibase_item": "Q2"}},
        {"title": "Big Listed", "pageprops": {"wikibase_item": "Q3"}},
        {"title": "2020 Leak", "pageprops": {"wikibase_item": "Q4"}},
    ]}}
ORG = {"organization": {"ein": 123456789, "name": "Acme Health Inc", "address": "1 Main St",
                        "city": "Springfield", "state": "IL", "zipcode": "62701"},
       "filings_with_data": [{"tax_prd": 201912, "tax_prd_yr": 2019, "totrevenue": 45000000},
                             {"tax_prd": 202112, "tax_prd_yr": 2021, "totrevenue": 52000000}]}


def fake_fetch(request, **kwargs):
    url = request.full_url
    if "en.wikipedia.org" in url:
        return json.dumps(PAGES).encode()
    if "wbgetentities" in url:
        ids = url.split("ids=")[1].split("&")[0].split("|")
        found = {q: ENTITIES.get(q, {"labels": {"en": {"value": {"Q142": "France"}.get(q, q)}}}) for q in ids}
        return json.dumps({"entities": found}).encode()
    if "propublica" in url and "/organizations/123456789" in url:
        return json.dumps(ORG).encode()
    raise AssertionError(f"unexpected request {url}")


def company(name, title, key, status="Unknown", features=None):
    return {"company_name": name, "company_key": key, "filter_status": status,
            "features": {"wikipedia_title": title, **(features or {})},
            "incidents": [{"incident_id": f"i-{key}", "incident_date": "2020"}]}


class WikidataTests(unittest.TestCase):
    def test_tags(self):
        companies = [company("Acme", "Acme", "a"), company("Euro Shop", "Euro Shop", "b"),
                     company("Big Listed", "Big Listed", "c"), company("Leak Co", "2020 Leak", "d"),
                     {"company_name": "No Link", "company_key": "e", "features": {}, "incidents": []}]
        collector = WikidataCompanyCollector(companies, delay_seconds=0, sleep=lambda s: None)
        with mock.patch("cyber_loss_pipeline.collectors.wikidata_company.fetch_bytes", fake_fetch):
            records = {r.company_name: r.company_features for r in collector.collect()}
        self.assertEqual(records["Acme"], {"company_type": "nonprofit", "country": "USA", "ein": "123456789",
                                           "wikidata_id": "Q1"})  # redirect "Acme" -> "Acme Health" followed
        self.assertEqual(records["Euro Shop"]["country"], "France")
        self.assertEqual(records["Big Listed"]["company_type"], "public")
        self.assertEqual(records["Big Listed"]["sec_cik"], 837465)
        self.assertNotIn("Leak Co", records)  # the article is about the event, not the company
        self.assertIn("event or a person", collector.skipped_reasons[0])

    def test_compact_entity_skips_deprecated(self):
        raw = {"claims": {"P17": [{"rank": "deprecated", "mainsnak": {"datavalue": {"value": {"id": "Q1"}}}},
                                  _claim({"id": "Q30"})]}}
        self.assertEqual(compact_entity(raw)["P17"], ["Q30"])
        self.assertEqual(tags({"P31": ["Q327333"]}, {})["company_type"], "government")


class ProPublicaTests(unittest.TestCase):
    def test_only_nonprofits_still_unknown(self):
        companies = [
            company("Acme Health", None, "a", features={"company_type": "nonprofit", "ein": "123456789"}),
            company("Decided", None, "b", status="No", features={"company_type": "nonprofit", "ein": "1"}),
            company("Listed", None, "c", features={"company_type": "public", "ein": "2"}),
        ]
        collector = ProPublica990Collector(companies, delay_seconds=0, sleep=lambda s: None)
        with mock.patch("cyber_loss_pipeline.collectors.propublica_990.fetch_bytes", fake_fetch):
            records = list(collector.collect())
        self.assertEqual([r.company_name for r in records], ["Acme Health"])
        features = records[0].company_features
        self.assertEqual(features["revenue"], 52000000)  # 2019 and 2021 are equally near 2020: the later one
        self.assertEqual(features["registered_address"], "1 Main St, Springfield, IL 62701")
        self.assertTrue(features["revenue_period"].startswith("FY2021 (IRS Form 990"))

    def test_name_search_needs_one_exact_match(self):
        collector = ProPublica990Collector([], offline=True, cache={"searches": {
            "acme health": [{"ein": "1", "name": "Acme Health Inc"}, {"ein": "2", "name": "Acme Health Fund"}],
            "twin": [{"ein": "3", "name": "Twin Inc"}, {"ein": "4", "name": "Twin Corp"}],
        }})
        self.assertEqual(collector._ein_by_name("Acme Health"), "1")
        self.assertIsNone(collector._ein_by_name("Twin"))  # two organizations with the same name

    def test_best_filing(self):
        filings = [{"year": 2018, "revenue": 1}, {"year": 2020, "revenue": 2}]
        self.assertEqual(best_filing(filings, 2019)["year"], 2020)  # tie -> the later year
        self.assertEqual(best_filing(filings, None)["year"], 2020)


class AnyStartingPointTests(unittest.TestCase):
    """One chain for every starting point: Wikipedia rows get tagged, the EDPB country rule works."""

    def test_wikipedia_then_c0_and_c1(self):
        page = ('<table class="wikitable"><tr><th>Entity</th><th>Year</th><th>Records</th>'
                '<th>Organization type</th><th>Method</th><th>Sources</th></tr>'
                '<tr><td><a href="/wiki/Acme">Acme</a></td><td>2020</td><td>5,000</td>'
                '<td>healthcare</td><td>hacked</td><td></td></tr>'
                '<tr><td><a href="/wiki/Euro_Shop">Euro Shop</a></td><td>2020</td><td>9,000</td>'
                '<td>retail</td><td>hacked</td><td></td></tr></table>')
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "list.html").write_text(page, encoding="utf-8")
            sources = root / "sources.toml"
            sources.write_text(
                f'[[sources]]\nkey = "w"\nenabled = true\ncollector = "wikipedia_breaches"\n'
                f'data_url = "{(root / "list.html").as_uri()}"\n\n'
                '[[sources]]\nkey = "c0"\nenabled = true\ncollector = "wikidata_company"\ndelay_seconds = 0\n\n'
                '[[sources]]\nkey = "pp"\nenabled = true\ncollector = "propublica_990"\ndelay_seconds = 0\n',
                encoding="utf-8")
            with mock.patch("cyber_loss_pipeline.collectors.wikidata_company.fetch_bytes", fake_fetch), \
                    mock.patch("cyber_loss_pipeline.collectors.propublica_990.fetch_bytes", fake_fetch):
                result = run_weekly(sources, root / "db.sqlite", ROOT / "config" / "taxonomy_mapping.csv",
                                    root / "out", environment={}, filters_path=ROOT / "config" / "filters.toml")
            self.assertEqual(result["failed"], {})
            rows = {r[0]: r for r in load_workbook(root / "out" / "incident_template.xlsx")["All Incidents"]
                    .iter_rows(min_row=2, values_only=True)}
        self.assertEqual(rows["Acme"][6], 52000000)   # G from Form 990, found through the Wikidata EIN
        self.assertEqual(rows["Acme"][25], "Yes")
        self.assertEqual(rows["Euro Shop"][5], "France")
        self.assertEqual(rows["Euro Shop"][25], "No")  # outside the US, no revenue lookup needed


if __name__ == "__main__":
    unittest.main()
