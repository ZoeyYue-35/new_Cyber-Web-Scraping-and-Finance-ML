"""Wikipedia in the scheduled weekly run (--state): skip when the page is unchanged, enrich only new rows,
and never delete what earlier weeks found.

Each "week" points the Wikipedia source at a different saved copy of the page,
built from the 12-entity-row fixture; the SEC source reads the offline sample.
"""
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from bs4 import BeautifulSoup

from cyber_loss_pipeline.pipeline import run_weekly

ROOT = Path(__file__).parents[1]
FIXTURES = Path(__file__).parent / "fixtures"
WIKI_SAMPLE = FIXTURES / "wikipedia_breaches_sample.html"
SEC_SAMPLE = FIXTURES / "sec_cache_sample.json"


def _page_with_entity_rows(target: Path, keep) -> None:
    """Copy the fixture, keeping only the entity-table rows whose index is in ``keep``."""
    soup = BeautifulSoup(WIKI_SAMPLE.read_text(encoding="utf-8"), "html.parser")
    for table in soup.find_all("table", class_="wikitable"):
        header = table.find("tr").find_all(["th", "td"])
        if header and header[0].get_text(strip=True).lower() == "government":
            continue
        for index, row in enumerate(table.find_all("tr")[1:]):
            if index not in keep:
                row.decompose()
    target.write_text(str(soup), encoding="utf-8")


def _incident_count(db: Path) -> int:
    with sqlite3.connect(db) as connection:
        return connection.execute("SELECT COUNT(*) FROM incidents").fetchone()[0]


class WeeklyIncrementalTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.page = self.root / "page.html"
        self.db = self.root / "db.sqlite"
        self.state = self.root / "state.json"
        self.sources = self.root / "sources.toml"
        self.sources.write_text(
            "[[sources]]\n"
            'key = "wikipedia_breaches"\nname = "Wikipedia"\nenabled = true\n'
            'collector = "wikipedia_breaches"\n'
            f'data_url = "{self.page.resolve().as_posix()}"\n\n'
            "[[sources]]\n"
            'key = "firmographic_enrichment"\nname = "SEC"\nenabled = true\n'
            'collector = "sec_company_facts"\n'
            f'cache_path = "{SEC_SAMPLE.resolve().as_posix()}"\n',
            encoding="utf-8",
        )

    def tearDown(self):
        self.tmp.cleanup()

    def _run(self, full=False):
        return run_weekly(
            self.sources, self.db, ROOT / "config" / "taxonomy_mapping.csv", self.root / "out",
            environment={}, filters_path=ROOT / "config" / "filters.toml",
            state_path=self.state, full=full,
        )

    def test_weeks(self):
        # Week 1: the page has the first 8 entity rows.
        _page_with_entity_rows(self.page, range(8))
        first = self._run()
        self.assertEqual(first["status"], "ran")
        self.assertEqual(first["changed_incidents"], 8)
        self.assertEqual(_incident_count(self.db), 8)

        # Week 2: nobody edited the page -> stop before any work.
        second = self._run()
        self.assertEqual(second["status"], "no_change")
        self.assertNotIn("sources", second)

        # Week 3: 4 rows added -> only those 4 go through enrichment; the 8 stay.
        _page_with_entity_rows(self.page, range(12))
        third = self._run()
        self.assertEqual(third["status"], "ran")
        self.assertEqual(third["changed_incidents"], 4)
        self.assertEqual(third["sources"]["wikipedia_breaches"]["unchanged"], 8)
        self.assertEqual(_incident_count(self.db), 12)

        # Week 4: rows removed from Wikipedia -> nothing is deleted from our results.
        _page_with_entity_rows(self.page, range(8, 12))
        fourth = self._run()
        self.assertEqual(fourth["changed_incidents"], 0)
        self.assertEqual(_incident_count(self.db), 12)

        # The state file keeps one history line per week.
        state = json.loads(self.state.read_text(encoding="utf-8"))
        self.assertEqual([entry["status"] for entry in state["history"]],
                         ["ran", "no_change", "ran", "ran"])

    def test_earlier_enrichment_is_kept(self):
        # ADT (an SEC company in the sample) is enriched in week 1 and must keep
        # its revenue after week 2 adds other rows and skips it in enrichment.
        _page_with_entity_rows(self.page, range(12))
        self._run()
        with sqlite3.connect(self.db) as connection:
            before = connection.execute("SELECT COUNT(*) FROM company_features").fetchone()[0]
        self.assertGreater(before, 0)
        self.page.write_text(self.page.read_text(encoding="utf-8") + "<!-- edit -->", encoding="utf-8")
        result = self._run()
        self.assertEqual(result["status"], "ran")
        self.assertEqual(result["changed_incidents"], 0)
        with sqlite3.connect(self.db) as connection:
            after = connection.execute("SELECT COUNT(*) FROM company_features").fetchone()[0]
        self.assertEqual(after, before)

    def test_full_rerun_enriches_everything(self):
        _page_with_entity_rows(self.page, range(12))
        self._run()
        result = self._run(full=True)
        self.assertEqual(result["status"], "ran")
        self.assertNotIn("changed_incidents", result)


if __name__ == "__main__":
    unittest.main()
