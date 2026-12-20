"""Generic import of an already-scraped starting point (collectors/incident_file.py)
and the per-source config files (config/sources.d/)."""
import sys
import tempfile
import unittest
from pathlib import Path

from openpyxl import load_workbook

from cyber_loss_pipeline.collectors.base import RunContext, SkipSource
from cyber_loss_pipeline.collectors.incident_file import IncidentFileCollector
from cyber_loss_pipeline.collectors.sec_company_facts import alias_files, load_aliases
from cyber_loss_pipeline.pipeline import run_weekly
from cyber_loss_pipeline.source_config import load_sources

ROOT = Path(__file__).parents[1]


class IncidentFileTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def _collector(self, text: str, name="list.csv", **source):
        path = self.root / name
        path.write_text(text, encoding="utf-8")
        config = {"key": "x", "name": "Test portal", "path": str(path), **source}
        return IncidentFileCollector.from_config(config, RunContext())

    def test_columns_dates_counts_and_features(self):
        collector = self._collector(
            "Name of Covered Entity,State,Breach Submission Date,Individuals Affected,Type of Breach,Link\n"
            "Acme Clinic,TX,03/05/2024,\"12,500\",Hacking/IT Incident,https://example.invalid/1\n"
            "Beta Health,CA,\"March 7, 2024\",n/a,Theft,\n"
            ",CA,2024-01-01,5,Theft,\n"
            "Gamma LLC,NY,sometime in 2024,7,Loss,\n",
            landing_url="https://example.invalid/portal",
            columns={"company_name": "Name of Covered Entity", "state_or_province": "State",
                     "incident_date": "Breach Submission Date", "individuals_affected": "Individuals Affected",
                     "attack_type": "Type of Breach", "source_url": "Link"},
        )
        records = list(collector.collect())
        self.assertEqual([r.company_name for r in records], ["Acme Clinic", "Beta Health", "Gamma LLC"])
        acme, beta, gamma = records
        self.assertEqual(acme.incident_date, "2024-03-05")
        self.assertEqual(acme.individuals_affected, 12500)
        self.assertEqual(acme.company_features, {"state_or_province": "TX"})
        self.assertEqual(acme.source_url, "https://example.invalid/1")
        self.assertEqual(beta.incident_date, "2024-03-07")
        self.assertIsNone(beta.individuals_affected)            # "n/a" is left blank, not guessed
        self.assertEqual(beta.source_url, "https://example.invalid/portal")
        self.assertIsNone(gamma.incident_date)                  # unreadable date left blank
        self.assertEqual(collector.skipped_rows, 1)            # the row with no company
        self.assertEqual(len(collector.skipped_reasons), 3)
        self.assertNotEqual(acme.source_record_id, beta.source_record_id)

    def test_jsonl_and_record_id(self):
        collector = self._collector(
            '{"company_name": "Acme", "incident_date": "2023", "source_record_id": "A-1"}\n',
            name="list.jsonl",
        )
        (record,) = list(collector.collect())
        self.assertEqual(record.source_record_id, "A-1")
        self.assertEqual(record.incident_date, "2023")

    def test_unknown_column_mapping_is_an_error(self):
        with self.assertRaises(ValueError):
            self._collector("a\n1\n", columns={"compnay_name": "a"})

    def test_missing_file_is_skipped_not_failed(self):
        with self.assertRaises(SkipSource):
            IncidentFileCollector.from_config({"key": "x", "path": str(self.root / "nope.csv")}, RunContext())

    def test_command_runs_the_scraper_first(self):
        script = self.root / "scrape.py"
        out = self.root / "out.csv"
        script.write_text(
            "import sys\nopen(sys.argv[1], 'w').write('company_name\\nFresh Co\\n')\n", encoding="utf-8")
        source = {"key": "x", "path": str(out), "command": [sys.executable, str(script), str(out)]}
        self.assertIsNone(IncidentFileCollector.probe_version(source))   # unknown until it runs
        collector = IncidentFileCollector.from_config(source, RunContext())
        self.assertEqual([r.company_name for r in collector.collect()], ["Fresh Co"])

    def test_probe_is_the_file_hash(self):
        path = self.root / "list.csv"
        path.write_text("company_name\nAcme\n", encoding="utf-8")
        first = IncidentFileCollector.probe_version({"path": str(path)})
        self.assertTrue(first.startswith("sha256:"))
        path.write_text("company_name\nAcme\nBeta\n", encoding="utf-8")
        self.assertNotEqual(IncidentFileCollector.probe_version({"path": str(path)}), first)

    def test_end_to_end_template(self):
        (self.root / "list.csv").write_text(
            "company_name,incident_date,individuals_affected,country,revenue,as_of_date\n"
            "Mid Clinic,2024-02-01,4000,USA,36000000,2023-12-31\n", encoding="utf-8")
        sources = self.root / "sources.toml"
        sources.write_text(
            f'[[sources]]\nkey = "x"\nname = "Test portal"\nenabled = true\ncollector = "incident_file"\n'
            f'path = "{(self.root / "list.csv").as_posix()}"\n', encoding="utf-8")
        result = run_weekly(sources, self.root / "db.sqlite", ROOT / "config" / "taxonomy_mapping.csv",
                            self.root / "out", environment={}, filters_path=ROOT / "config" / "filters.toml")
        self.assertEqual(result["failed"], {})
        row = next(load_workbook(self.root / "out" / "incident_template.xlsx")["All Incidents"]
                   .iter_rows(min_row=2, values_only=True))
        self.assertEqual(row[0], "Mid Clinic")
        self.assertEqual(row[6], 36000000)
        self.assertEqual(row[10], 4000)
        self.assertEqual(row[25], "Yes")


class SourceConfigTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        (self.root / "sources.d").mkdir()
        self.main = self.root / "sources.toml"
        self.main.write_text(
            'include = "sources.d/*.toml"\n\n'
            '[[sources]]\nkey = "c1"\nenabled = true\ncollector = "sec_company_facts"\n\n'
            '[[sources]]\nkey = "hhs_ocr"\nenabled = false\n', encoding="utf-8")

    def tearDown(self):
        self.tmp.cleanup()

    def _add(self, name, body):
        (self.root / "sources.d" / name).write_text(body, encoding="utf-8")

    def test_included_files_add_and_replace(self):
        self._add("b_edpb.toml", '[[sources]]\nkey = "edpb"\nenabled = true\n')
        self._add("a_hhs.toml", '[[sources]]\nkey = "hhs_ocr"\nenabled = true\ncollector = "incident_file"\n')
        sources = load_sources(self.main)
        self.assertEqual([s["key"] for s in sources], ["c1", "hhs_ocr", "edpb"])
        self.assertTrue(sources[1]["enabled"])          # the placeholder was replaced

    def test_same_key_in_two_files_is_an_error(self):
        self._add("a.toml", '[[sources]]\nkey = "dup"\n')
        self._add("b.toml", '[[sources]]\nkey = "dup"\n')
        with self.assertRaises(ValueError):
            load_sources(self.main)

    def test_file_without_include_is_read_alone(self):
        self._add("a.toml", '[[sources]]\nkey = "extra"\n')
        alone = self.root / "alone.toml"
        alone.write_text('[[sources]]\nkey = "only"\n', encoding="utf-8")
        self.assertEqual([s["key"] for s in load_sources(alone)], ["only"])

    def test_repo_config_loads(self):
        keys = [s["key"] for s in load_sources(ROOT / "config" / "sources.toml")]
        self.assertEqual(len(keys), len(set(keys)))
        self.assertIn("wikidata_company", keys)


class AliasFilesTests(unittest.TestCase):
    def test_glob_and_both_column_names(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "a.csv").write_text("company_name,cik\nFacebook,1326801\n", encoding="utf-8")
            (root / "b.csv").write_text("wikipedia_entity,cik\nTJ Maxx,109198\n", encoding="utf-8")
            files = alias_files(f"{root.as_posix()}/*.csv")
            merged = {}
            for path in files:
                merged.update(load_aliases(path))
        self.assertEqual(merged, {"Facebook": 1326801, "TJ Maxx": 109198})

    def test_repo_alias_files_parse(self):
        for path in alias_files("config/sec_aliases/*.csv"):
            self.assertTrue(load_aliases(path), path.name)


if __name__ == "__main__":
    unittest.main()
