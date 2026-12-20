"""Starting point #9: Wikipedia "List of data breaches" + SEC company facts (C1).

Fixtures are real data saved on 2026-12-18:
* wikipedia_breaches_sample.html: the first 3 Government rows and first 12
  Entity rows of revision 1391151211, with the references they cite.
* sec_cache_sample.json: SEC tickers / submissions / 10-K revenue facts for
  ADT, Duolingo and AT&T (subset of research/wikipedia/sec_cache.json).
The full saved page (389 entity rows) is tested too, from research/wikipedia/.
"""
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from openpyxl import load_workbook

from cyber_loss_pipeline.collectors.sec_company_facts import (
    SecCompanyFactsCollector,
    annual_revenue,
    build_name_index,
    company_features,
    normalize_for_match,
)
from cyber_loss_pipeline.collectors.wikipedia_breaches import (
    WikipediaBreachesCollector,
    org_type_to_naics,
    parse_records,
)
from cyber_loss_pipeline.filters import FilterRules
from cyber_loss_pipeline.normalization import normalize_iso_date
from cyber_loss_pipeline.pipeline import run_weekly
from test_enrichment import fake_fetch  # mocked Wikidata / ProPublica answers
from cyber_loss_pipeline.pipeline import run_weekly

ROOT = Path(__file__).parents[1]
FIXTURES = Path(__file__).parent / "fixtures"
WIKI_SAMPLE = FIXTURES / "wikipedia_breaches_sample.html"
SEC_SAMPLE = FIXTURES / "sec_cache_sample.json"
FULL_PAGE = ROOT / "research" / "wikipedia" / "wikipedia_list_of_data_breaches_rev1391151211.html"


def _wiki(path: Path, include_government: bool = False) -> list:
    return list(WikipediaBreachesCollector(path.resolve().as_uri(), include_government=include_government).collect())


class ParseRecordsTests(unittest.TestCase):
    def test_counts(self):
        self.assertEqual(parse_records("6,400,000"), 6_400_000)
        self.assertEqual(parse_records("1.3 million"), 1_300_000)
        self.assertEqual(parse_records("Over 10M customer records"), 10_000_000)
        self.assertEqual(parse_records("Allegedly 8,000 children's records"), 8_000)
        self.assertEqual(parse_records("2,900,000,000+"), 2_900_000_000)

    def test_not_a_record_count(self):
        for text in ("unknown", "", None, "2.5", "1,200 stores", "40 schools", "50 GB"):
            self.assertIsNone(parse_records(text), text)

    def test_org_type_to_naics(self):
        self.assertEqual(org_type_to_naics("healthcare"), "62")
        self.assertEqual(org_type_to_naics("web"), "51")
        self.assertIsNone(org_type_to_naics(None))

    def test_year_only_dates_are_kept(self):
        self.assertEqual(normalize_iso_date("2022"), "2022")
        self.assertEqual(normalize_iso_date("2022-07"), "2022-07")
        self.assertEqual(normalize_iso_date("07/04/2022"), "2022-07-04")
        with self.assertRaises(ValueError):
            normalize_iso_date("sometime in 2022")


class WikipediaCollectorTests(unittest.TestCase):
    def test_sample_rows(self):
        records = _wiki(WIKI_SAMPLE)
        self.assertEqual(len(records), 12)  # government rows are off by default
        by_name = {record.company_name: record for record in records}
        adt = by_name["ADT Inc."]
        self.assertEqual(adt.incident_date, "2024")
        self.assertEqual(adt.individuals_affected, 30_800)
        self.assertTrue(adt.source_url.startswith("https://www.bleepingcomputer.com/"))
        self.assertEqual(by_name["23andMe"].individuals_affected, 6_900_000)
        self.assertEqual(by_name["23andMe"].company_features["naics_code"], "62")
        # A row without a cited link falls back to the Wikipedia page itself.
        self.assertTrue(by_name["Accenture"].source_url.startswith("https://en.wikipedia.org/wiki/List_of_data_breaches"))

    def test_government_rows_on_request(self):
        records = _wiki(WIKI_SAMPLE, include_government=True)
        self.assertEqual(len(records), 15)
        self.assertTrue(any("(Queensland, Australia)" in record.company_name for record in records))

    def test_full_saved_page(self):
        records = _wiki(FULL_PAGE)
        self.assertEqual(len(records), 389)
        self.assertGreater(sum(record.individuals_affected is not None for record in records), 320)
        self.assertEqual(len(_wiki(FULL_PAGE, include_government=True)), 501)


class SecParsingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cache = json.loads(SEC_SAMPLE.read_text(encoding="utf-8"))

    def test_name_matching(self):
        self.assertEqual(normalize_for_match("ADT Inc."), normalize_for_match("ADT INC"))
        self.assertEqual(normalize_for_match("AT&T"), normalize_for_match("AT and T Inc."))
        index = build_name_index(self.cache["tickers"])
        self.assertEqual(index[normalize_for_match("Duolingo")], {1562088})
        self.assertEqual(index[normalize_for_match("AT&T")], {732717})  # several tickers, one CIK

    def test_revenue_for_the_breach_year(self):
        facts = self.cache["companies"]["732717"]["facts"]
        value_2010, period_2010, _ = annual_revenue(facts, 2010)
        value_2024, period_2024, _ = annual_revenue(facts, 2024)
        self.assertTrue(period_2010.startswith("FY2010"))
        self.assertTrue(period_2024.startswith("FY2024"))
        self.assertNotEqual(value_2010, value_2024)

    def test_company_features(self):
        company = self.cache["companies"]["1562088"]
        features = company_features(1562088, company["submissions"], company["facts"], 2023)
        self.assertEqual(features["country"], "USA")
        self.assertEqual(features["state_or_province"], "PA")
        self.assertEqual(features["ticker"], "DUOL")
        self.assertGreater(features["revenue"], 100_000_000)

    def test_only_unique_matches_are_used(self):
        companies = [
            {"company_name": "Duolingo", "incidents": [{"incident_id": "i1", "incident_date": "2023"}]},
            {"company_name": "Some Private Hospital", "incidents": [{"incident_id": "i2", "incident_date": "2023"}]},
        ]
        collector = SecCompanyFactsCollector(companies, cache=self.cache)
        records = list(collector.collect())
        self.assertEqual([record.incident_id for record in records], ["i1"])
        self.assertEqual(records[0].company_features["for_incident_id"], "i1")


class RevenueYearGapTests(unittest.TestCase):
    """Revenue from a year far from the breach only decides clear cases."""

    def setUp(self):
        self.rules = FilterRules.from_toml(ROOT / "config" / "filters.toml")

    def _status(self, revenue, period, incident):
        features = {"revenue": revenue, "revenue_period": period, "country": "USA"}
        return self.rules.evaluate(features, incident)

    def test_close_year_is_used_normally(self):
        self.assertEqual(self._status(50e6, "FY2024 (10-K)", "2024").status, "Yes")
        self.assertEqual(self._status(5e9, "FY2025 (10-K)", "2024").status, "No")

    def test_far_later_year(self):
        # Snapchat: 2013 breach, first 10-K revenue is FY2015 ($58.7M): not a Yes.
        result = self._status(58_663_000, "FY2015 (10-K)", "2013")
        self.assertEqual(result.status, "Unknown")
        self.assertIn("need breach-year revenue", result.detail)
        # Bank of America: 2005 breach, FY2007 $66.8B: still clearly No.
        self.assertEqual(self._status(66.8e9, "FY2007 (10-K)", "2005").status, "No")
        # Dropbox: 2012 breach, FY2016 $845M: could have been under $100M in 2012.
        self.assertEqual(self._status(844.8e6, "FY2016 (10-K)", "2012").status, "Unknown")


class WikipediaPipelineTests(unittest.TestCase):
    def test_wikipedia_then_sec_then_filter(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sources = root / "sources.toml"
            sources.write_text(
                "[[sources]]\n"
                'key = "wikipedia_breaches"\nname = "Wikipedia"\nenabled = true\n'
                'collector = "wikipedia_breaches"\n'
                f'data_url = "{WIKI_SAMPLE.resolve().as_uri()}"\n\n'
                "[[sources]]\n"
                'key = "firmographic_enrichment"\nname = "SEC"\nenabled = true\n'
                'collector = "sec_company_facts"\n'
                f'cache_path = "{SEC_SAMPLE.resolve().as_posix()}"\n',
                encoding="utf-8",
            )
            result = run_weekly(
                sources, root / "db.sqlite", ROOT / "config" / "taxonomy_mapping.csv", root / "out",
                environment={}, filters_path=ROOT / "config" / "filters.toml",
            )
            self.assertEqual(result["failed"], {})
            workbook = load_workbook(root / "out" / "incident_template.xlsx")
        rows = {row[0]: row for row in workbook["All Incidents"].iter_rows(min_row=2, values_only=True)}
        self.assertEqual(len(rows), 12)
        adt = rows["ADT Inc"]  # trailing "." is dropped by name normalization
        self.assertEqual(adt[5], "USA")        # F. Country, from SEC
        self.assertGreater(adt[6], 1e9)        # G. Revenue, FY2024 10-K
        self.assertEqual(adt[10], 30_800)      # K. Records, from Wikipedia
        self.assertEqual(adt[25], "No")        # Z. revenue far above $100M
        self.assertEqual(rows["23andMe"][25], "Unknown")  # not matched in the 3-company SEC sample


class WikipediaLinksFeedC0Tests(unittest.TestCase):
    """The Wikipedia list links each company's own article; C0 (Wikidata) and C1 (Form 990) use it."""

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
