"""California AG collector on a real sample of the public CSV.

tests/fixtures/california_ag_sample.csv holds the 78 notices the California AG
published between 2026-11-02 and 2026-12-03 (downloaded 2026-12-04 from
https://oag.ca.gov/privacy/databreach/list, "Download Full Data Breach List").
The full export has ~5,500 rows since 2012 and the same three columns.
"""
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from openpyxl import load_workbook

from cyber_loss_pipeline.collectors.california_ag import CaliforniaAGCollector
from cyber_loss_pipeline.pipeline import run_weekly

ROOT = Path(__file__).parents[1]
SAMPLE = Path(__file__).parent / "fixtures" / "california_ag_sample.csv"
LANDING = "https://oag.ca.gov/privacy/databreach/list"


class CaliforniaAGRealSampleTests(unittest.TestCase):
    def _records(self):
        collector = CaliforniaAGCollector("https://oag.ca.gov/privacy/databreach/list-export", LANDING)
        with patch(
            "cyber_loss_pipeline.collectors.california_ag.fetch_bytes",
            return_value=SAMPLE.read_bytes(),
        ):
            return list(collector.collect()), collector

    def test_every_row_becomes_a_record(self):
        records, collector = self._records()
        self.assertEqual(len(records), 78)
        self.assertEqual(collector.skipped_rows, 0)
        self.assertTrue(all(record.losses == () for record in records))  # CA AG has no $ amounts
        self.assertTrue(all(record.source_url == LANDING for record in records))

    def test_dates_names_and_blanks(self):
        records = {record.raw["raw"]["breach_dates"] or record.company_name: record for record in self._records()[0]}
        multi = records["10/08/2026, 10/15/2026"]
        self.assertEqual(multi.incident_date, "2026-10-08")  # first listed breach date
        self.assertEqual(multi.published_date, "12/03/2026")
        cibc = records["CIBC Bank USA"]  # breach date left blank by the company
        self.assertIsNone(cibc.incident_date)
        names = {record.company_name for record in self._records()[0]}
        self.assertIn("OPN Healthcare, Inc.", names)  # leading space removed
        self.assertIn('Kern Medical, owned and operated by Kern County Hospital Authority ("Kern Medical")', names)

    def test_full_flow_to_professor_template(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            sources = root / "sources.toml"
            sources.write_text(
                "[[sources]]\n"
                'key = "state_attorneys_general"\n'
                "enabled = true\n"
                'collector = "california_ag_csv"\n'
                f'landing_url = "{LANDING}"\n'
                f'data_url = "{SAMPLE.resolve().as_uri()}"\n',
                encoding="utf-8",
            )
            result = run_weekly(
                sources, root / "db.sqlite", ROOT / "config" / "taxonomy_mapping.csv", root / "out",
                environment={}, filters_path=ROOT / "config" / "filters.toml",
            )
            self.assertEqual(result["failed"], {})
            workbook = load_workbook(root / "out" / "incident_template.xlsx")
        everything = workbook["All Incidents"]
        # 78 notices -> 77 incidents: Dorsata filed the same breach twice.
        self.assertEqual(everything.max_row - 1, 77)
        # No revenue yet (needs Stage C1), so no row can pass the filters.
        self.assertEqual(workbook["Scrape Template"].max_row, 1)
        self.assertEqual({row[25] for row in everything.iter_rows(min_row=2, values_only=True)}, {"Unknown"})


if __name__ == "__main__":
    unittest.main()
