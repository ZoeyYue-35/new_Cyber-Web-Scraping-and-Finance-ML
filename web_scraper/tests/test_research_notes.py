"""Research notes (Stage C) attach to incidents from a starting point (no new
incidents), features from several sources are merged, losses for an incident
that is not on the list are skipped."""
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from openpyxl import load_workbook

from cyber_loss_pipeline.pipeline import run_weekly

ROOT = Path(__file__).parents[1]
# Any starting point works; a CSV import (collectors/incident_file.py) keeps the test
# independent of the source-specific collectors.
LIST_CSV = (
    "Organization,Breach year,Records\n"
    '"Mid Clinic, Inc.",2026,"4,000"\n'
    'Big Health,2024,"90,000"\n'
)


class ResearchNotesTests(unittest.TestCase):
    def test_notes_attach_and_merge(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "list.csv").write_text(LIST_CSV, encoding="utf-8")
            c1 = [
                {"company_name": "Mid Clinic, Inc.", "source_url": "https://example.invalid/990",
                 "company_features": {"revenue": 36000000, "as_of_date": "2026-01-31"}},
                {"company_name": "Mid Clinic, Inc.", "source_url": "https://example.invalid/registry",
                 "company_features": {"country": "USA", "naics_code": "621", "as_of_date": "2025-01-31"},
                 "individuals_affected": 4000, "attack_type": "Ransomware", "data_types_exposed": "SSN, medical"},
                {"company_name": "Big Health", "source_url": "https://example.invalid/big",
                 "company_features": {"revenue": 218000000, "country": "USA"}},
                {"company_name": "Nobody Corp", "source_url": "https://example.invalid/none"},
            ]
            c2 = [
                {"company_name": "Big Health", "source_url": "https://example.invalid/settlement",
                 "losses": [{"amount": "1300000", "currency": "USD", "reported_term": "class action settlement",
                             "evidence_text": "x", "evidence_locator": "p1"}]},
                {"company_name": "Mid Clinic, Inc.", "incident_date": "2023-02",
                 "source_url": "https://example.invalid/old",
                 "losses": [{"amount": "5", "currency": "USD", "reported_term": "legal", "evidence_text": "x"}]},
            ]
            for name, rows in (("c1.jsonl", c1), ("c2.jsonl", c2)):
                (root / name).write_text("\n".join(json.dumps(row) for row in rows), encoding="utf-8")
            sources = root / "sources.toml"
            sources.write_text(
                f'[[sources]]\nkey = "list"\nname = "Test list"\nenabled = true\ncollector = "incident_file"\n'
                f'path = "{(root / "list.csv").as_posix()}"\n'
                'columns = {company_name = "Organization", incident_date = "Breach year", '
                'individuals_affected = "Records"}\n\n'
                f'[[sources]]\nkey = "c2"\nenabled = true\ncollector = "research_notes_c2"\n'
                f'path = "{root / "c2.jsonl"}"\nskip_filtered = false\n\n'
                f'[[sources]]\nkey = "c1"\nenabled = true\ncollector = "research_notes_c1"\npath = "{root / "c1.jsonl"}"\n',
                encoding="utf-8",
            )
            result = run_weekly(sources, root / "db.sqlite", ROOT / "config" / "taxonomy_mapping.csv",
                                root / "out", environment={}, filters_path=ROOT / "config" / "filters.toml")
            self.assertEqual(result["failed"], {})
            self.assertEqual(result["sources"]["c1"]["skipped_rows"], 1)  # Nobody Corp
            self.assertEqual(result["sources"]["c2"]["skipped_rows"], 1)  # 2023 incident not listed
            connection = sqlite3.connect(root / "db.sqlite")
            self.assertEqual(connection.execute("SELECT COUNT(*) FROM incidents").fetchone()[0], 2)
            connection.close()
            workbook = load_workbook(root / "out" / "incident_template.xlsx")
        template = workbook["Scrape Template"]
        self.assertEqual(template.max_row, 2)
        row = {cell.column_letter: cell.value for cell in template[2]}
        self.assertEqual(row["A"], "Mid Clinic, Inc")
        self.assertEqual(row["G"], 36000000)    # from the 990 source
        self.assertEqual(row["C"], "621")       # from the registry source (merged)
        self.assertEqual(row["K"], 4000)
        self.assertEqual(row["L"], "PII, PHI")
        self.assertEqual(row["X"], "Ransomware")
        walkthrough = [r for r in workbook["Walkthrough"].iter_rows(values_only=True)]
        self.assertTrue(any(r[0] and str(r[0]).startswith("Example 1: Mid Clinic") for r in walkthrough))
        self.assertTrue(any(r[3] == "Column N: counted" for r in walkthrough))
        everything = workbook["All Incidents"]
        big = next(r for r in everything.iter_rows(min_row=2, values_only=True) if r[0] == "Big Health")
        self.assertEqual(big[13], 1300000)  # N. Legal Costs
        self.assertEqual(big[25], "No")


if __name__ == "__main__":
    unittest.main()
