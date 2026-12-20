"""Scheduled weekly run (--state), for any starting point: skip when nothing changed,
enrich only what is new, never delete what earlier weeks found, and pick up a newly
added starting point without a full rerun.

The starting points are CSV imports (collectors/incident_file.py), whose version is
the file's hash; the SEC step reads the offline sample.
"""
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from cyber_loss_pipeline.pipeline import run_weekly

ROOT = Path(__file__).parents[1]
SEC_SAMPLE = Path(__file__).parent / "fixtures" / "sec_cache_sample.json"
ROWS = [f"Company {n},2024-0{1 + n % 9},{1000 * (n + 1)}" for n in range(12)]


def _write(path: Path, rows) -> None:
    path.write_text("company_name,incident_date,individuals_affected\n" + "\n".join(rows) + "\n",
                    encoding="utf-8")


def _incident_count(db: Path) -> int:
    with sqlite3.connect(db) as connection:
        return connection.execute("SELECT COUNT(*) FROM incidents").fetchone()[0]


class WeeklyIncrementalTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.list_a = self.root / "a.csv"
        self.db = self.root / "db.sqlite"
        self.state = self.root / "state.json"
        self.sources = self.root / "sources.toml"
        (self.root / "sources.d").mkdir()
        self.sources.write_text(
            'include = "sources.d/*.toml"\n\n'
            "[[sources]]\n"
            'key = "firmographic_enrichment"\nname = "SEC"\nenabled = true\n'
            'collector = "sec_company_facts"\n'
            f'cache_path = "{SEC_SAMPLE.resolve().as_posix()}"\n',
            encoding="utf-8",
        )
        self._add_source("a", self.list_a)

    def tearDown(self):
        self.tmp.cleanup()

    def _add_source(self, key: str, path: Path) -> None:
        (self.root / "sources.d" / f"{key}.toml").write_text(
            f'[[sources]]\nkey = "{key}"\nname = "List {key}"\nenabled = true\n'
            f'collector = "incident_file"\npath = "{path.as_posix()}"\n',
            encoding="utf-8",
        )

    def _run(self, full=False):
        return run_weekly(
            self.sources, self.db, ROOT / "config" / "taxonomy_mapping.csv", self.root / "out",
            environment={}, filters_path=ROOT / "config" / "filters.toml",
            state_path=self.state, full=full,
        )

    def test_weeks(self):
        _write(self.list_a, ROWS[:8])
        first = self._run()
        self.assertEqual(first["status"], "ran")
        self.assertEqual(first["changed_incidents"], 8)

        second = self._run()                       # file unchanged -> no work
        self.assertEqual(second["status"], "no_change")
        self.assertNotIn("sources", second)

        _write(self.list_a, ROWS)                  # 4 rows added -> only those are enriched
        third = self._run()
        self.assertEqual(third["changed_incidents"], 4)
        self.assertEqual(third["sources"]["a"]["unchanged"], 8)

        _write(self.list_a, ROWS[8:])              # rows removed at the source -> kept here
        fourth = self._run()
        self.assertEqual(fourth["changed_incidents"], 0)
        self.assertEqual(_incident_count(self.db), 12)

        state = json.loads(self.state.read_text(encoding="utf-8"))
        self.assertEqual([entry["status"] for entry in state["history"]], ["ran", "no_change", "ran", "ran"])

    def test_new_starting_point_is_picked_up(self):
        # A teammate merges a new starting point (a new file in sources.d/). The next
        # weekly run sees a new key, runs, and enriches only the new source's incidents.
        _write(self.list_a, ROWS[:8])
        self._run()
        list_b = self.root / "b.csv"
        _write(list_b, ["New Co,2025-05,300", "Other Co,2025-06,400"])
        self._add_source("b", list_b)
        result = self._run()
        self.assertEqual(result["status"], "ran")
        self.assertEqual(result["changed_incidents"], 2)
        self.assertEqual(result["sources"]["a"]["unchanged"], 8)
        self.assertEqual(_incident_count(self.db), 10)

    def test_full_rerun_enriches_everything(self):
        _write(self.list_a, ROWS)
        self._run()
        result = self._run(full=True)
        self.assertEqual(result["status"], "ran")
        self.assertNotIn("changed_incidents", result)


if __name__ == "__main__":
    unittest.main()
