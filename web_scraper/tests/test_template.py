"""Tests for the Professor's requirements: cost mapping (M-T), filters (Z),
the A-Z Scrape Template export, and the C1 -> C2 order inside Stage C."""

import json
import sqlite3
import tempfile
import unittest
from decimal import Decimal
from pathlib import Path

from openpyxl import load_workbook

from cyber_loss_pipeline.collectors import (
    STAGE_ENRICHMENT,
    STAGE_INCIDENT_LIST,
    Collector,
    register,
)
from cyber_loss_pipeline.export import export_all
from cyber_loss_pipeline.filters import FilterRules
from cyber_loss_pipeline.models import SourceRecord
from cyber_loss_pipeline.pipeline import run_jsonl, run_live
from cyber_loss_pipeline.taxonomy import Taxonomy
from cyber_loss_pipeline.template_export import normalize_data_types

CONFIG = Path(__file__).parents[1] / "config"
TAXONOMY = CONFIG / "taxonomy_mapping.csv"
FILTERS = CONFIG / "filters.toml"


class CostMappingTests(unittest.TestCase):
    def setUp(self):
        self.taxonomy = Taxonomy.from_csv(TAXONOMY)

    def column(self, term):
        match = self.taxonomy.match(term)
        if match.status == "needs_review":
            return None
        return self.taxonomy.template_column(match.category, match.subcategory)

    def test_source_wording_maps_to_professor_columns(self):
        self.assertEqual(self.column("Attorney fees and costs"), "N")
        self.assertEqual(self.column("class action settlement"), "N")
        self.assertEqual(self.column("Forensic investigation costs"), "O")
        self.assertEqual(self.column("third-party forensic investigation"), "O")
        self.assertEqual(self.column("crisis communications firm"), "P")
        self.assertEqual(self.column("hardware replacement"), "Q")
        self.assertEqual(self.column("lost revenue due to downtime"), "M")
        self.assertEqual(self.column("credit monitoring and notification costs"), "T")
        self.assertEqual(self.column("wire fraud loss"), "T")
        self.assertEqual(self.column("HIPAA civil money penalty"), "R")

    def test_ambiguous_wording_goes_to_review(self):
        for term in ("legal and forensic costs", "settlement", "ransom", "investigation costs",
                     "Ransom demand", "something unrelated"):
            with self.subTest(term=term):
                match = self.taxonomy.match(term)
                self.assertEqual(match.status, "needs_review")

    def test_every_auto_rule_agrees_with_its_category_column(self):
        for row in self.taxonomy.rows:
            if row["mapping_status"] == "needs_review":
                continue
            with self.subTest(term=row["source_term"]):
                expected = self.taxonomy.template_column(
                    row["target_category"] or None, row["target_subcategory"] or None
                )
                self.assertEqual((row["template_column"] or None), expected)

    def test_data_types_are_normalised(self):
        self.assertEqual(normalize_data_types("SSN, medical records"), "PII, PHI")
        self.assertEqual(normalize_data_types("payment card numbers", "PII"), "PII, PCI")
        self.assertIsNone(normalize_data_types(None, ""))


class FilterTests(unittest.TestCase):
    def test_labels(self):
        rules = FilterRules()
        self.assertEqual(rules.evaluate({"revenue": "42000000", "country": "USA"}).status, "Yes")
        self.assertEqual(rules.evaluate({"revenue": "42000000", "state_or_province": "CA"}).status, "Yes")
        self.assertEqual(rules.evaluate({"revenue": 5_000_000, "country": "USA"}).status, "No")
        self.assertEqual(rules.evaluate({"revenue": "42000000", "country": "Canada"}).status, "No")
        self.assertEqual(rules.evaluate({"country": "USA"}).status, "Unknown")
        self.assertEqual(rules.evaluate({}).status, "Unknown")

    def test_time_window_only_when_configured(self):
        features = {"revenue": "42000000", "country": "USA"}
        self.assertEqual(FilterRules().evaluate(features, "2015-01-01").status, "Yes")
        rules = FilterRules(incident_date_from="2023-12-01")
        self.assertEqual(rules.evaluate(features, "2015-01-01").status, "No")
        self.assertEqual(rules.evaluate(features, "2024-05-01").status, "Yes")

    def test_config_file_loads(self):
        rules = FilterRules.from_toml(FILTERS)
        self.assertEqual(rules.revenue_min_usd, Decimal("10000000"))
        self.assertEqual(rules.revenue_max_usd, Decimal("100000000"))
        self.assertIsNone(rules.incident_date_from)


class TemplateExportTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.root = Path(self.temp_dir.name)
        self.db = self.root / "test.sqlite"

    def tearDown(self):
        self.temp_dir.cleanup()

    def _load(self, records):
        path = self.root / "records.jsonl"
        path.write_text("\n".join(json.dumps(record) for record in records) + "\n", encoding="utf-8")
        run_jsonl(path, self.db, TAXONOMY)
        export_all(self.db, self.root / "out", TAXONOMY, FILTERS)
        return load_workbook(self.root / "out" / "incident_template.xlsx")

    @staticmethod
    def _record(company, record_id, features=None, losses=None, **extra):
        return {
            "source_name": "fixture",
            "source_record_id": record_id,
            "source_url": f"https://example.invalid/{record_id}",
            "company_name": company,
            "incident_date": "2025-03-01",
            "individuals_affected": 1200,
            "company_features": features or {},
            "losses": losses or [],
            **extra,
        }

    @staticmethod
    def _loss(amount, term, **extra):
        return {"amount": amount, "currency": "USD", "reported_term": term,
                "evidence_text": "synthetic", "evidence_locator": "p.1", **extra}

    def test_one_row_per_incident_with_cost_breakdown_and_filter(self):
        workbook = self._load(
            [
                self._record(
                    "Sample Dental Group LLC",
                    "dental",
                    features={
                        "revenue": 42000000,
                        "employees": 310,
                        "naics_code": "621210",
                        "state_or_province": "NY",
                        "registered_address": "1 Main St, Albany, NY 12207",
                        "phi_records": 80000,
                    },
                    attack_type="Ransomware",
                    data_types_exposed="names, SSN, treatment information",
                    losses=[
                        self._loss("100000", "attorney fees"),
                        self._loss("50000", "forensic investigation"),
                        self._loss("75000", "civil money penalty", regulation="HIPAA (HHS OCR)"),
                        self._loss("10000", "credit monitoring"),
                        self._loss("20000", "Regulatory fine"),  # no regulation -> not counted
                        self._loss("30000", "legal and forensic costs"),  # mixed -> review
                    ],
                ),
                self._record("Big Corp", "big", features={"revenue": 5e8, "country": "USA"}),
                self._record("Unknown Size Inc", "unknown"),
            ]
        )
        template = workbook["Scrape Template"]
        everything = workbook["All Incidents"]
        self.assertEqual(template.max_row, 2)  # header + the one qualifying incident
        self.assertEqual(everything.max_row, 4)
        self.assertEqual(template["A1"].value, "A. Company Name")
        self.assertEqual(template["Z1"].value, "Z. Meets Scraper Filters?")

        def value(letter):
            return template[f"{letter}2"].value

        self.assertEqual(value("A"), "Sample Dental Group LLC")
        self.assertEqual(value("B"), "Health Care and Social Assistance")
        self.assertEqual(value("E"), "NY")
        self.assertEqual(value("F"), "USA")
        self.assertEqual(value("G"), 42000000)
        self.assertEqual(value("J"), "PHI")
        self.assertEqual(value("K"), 1200)
        self.assertEqual(value("L"), "PII, PHI")
        self.assertEqual(value("N"), 100000)
        self.assertEqual(value("O"), 50000)
        self.assertEqual(value("R"), 75000)
        self.assertEqual(value("S"), "HIPAA (HHS OCR)")
        self.assertEqual(value("T"), 10000)
        self.assertEqual(value("U"), "Credit Monitoring")
        self.assertIsNone(value("M"))  # unknown stays blank, never 0
        self.assertTrue(str(value("V")).startswith("=IF(COUNT(M2:R2,T2)"))
        self.assertEqual(value("X"), "Ransomware")
        self.assertEqual(value("Z"), "Yes")
        self.assertEqual(template["AC2"].value, 50000)  # 20k fine w/o regulation + 30k mixed
        self.assertIn("without a named regulation", template["AD2"].value)
        self.assertIn("several cost columns", template["AD2"].value)

        statuses = {row[0].value: row[25].value for row in everything.iter_rows(min_row=2)}
        self.assertEqual(statuses["Big Corp"], "No")
        self.assertEqual(statuses["Unknown Size Inc"], "Unknown")
        self.assertIn("Cost Mapping", workbook.sheetnames)

    def test_fine_without_regulation_enters_review_queue(self):
        self._load([self._record("Co", "co", losses=[self._loss("20000", "Regulatory fine")])])
        connection = sqlite3.connect(self.db)
        reasons = [row[0] for row in connection.execute("SELECT reason FROM review_queue")]
        connection.close()
        self.assertTrue(any("regulation" in reason for reason in reasons))


# --- Stage C order ----------------------------------------------------------
def _incident(company):
    return SourceRecord.from_mapping(
        {"source_name": "order_test", "source_record_id": company, "source_url": "https://example.invalid",
         "company_name": company, "incident_date": "2025-01-01"}
    )


@register("test_order_incidents")
class OrderIncidents(Collector):
    stage = STAGE_INCIDENT_LIST

    @classmethod
    def from_config(cls, source, context):
        return cls()

    def collect(self):
        yield _incident("Mid Size Co")
        yield _incident("Huge Co")


@register("test_order_losses")
class OrderLosses(Collector):
    """Declared before C1 in sources.toml on purpose: must still run after C1."""

    stage = STAGE_ENRICHMENT
    enrichment_step = "C2"
    seen: dict[str, str] = {}
    to_enrich: list[str] = []

    @classmethod
    def from_config(cls, source, context):
        cls.seen = {row["company_name"]: row["filter_status"] for row in context.incident_companies}
        cls.to_enrich = [row["company_name"] for row in context.companies_to_enrich()]
        return cls()

    def collect(self):
        return iter(())


@register("test_order_firmographics")
class OrderFirmographics(Collector):
    stage = STAGE_ENRICHMENT
    enrichment_step = "C1"

    @classmethod
    def from_config(cls, source, context):
        return cls([row["company_name"] for row in context.incident_companies])

    def __init__(self, names):
        self.names = names

    def collect(self):
        revenue = {"Mid Size Co": 42_000_000, "Huge Co": 900_000_000}
        for name in self.names:
            yield SourceRecord.from_mapping(
                {"source_name": "order_firmo", "source_record_id": name, "source_url": "https://example.invalid",
                 "company_name": name,
                 "company_features": {"revenue": revenue[name], "country": "USA"}}
            )


class StageOrderTests(unittest.TestCase):
    def test_c1_runs_before_c2_and_c2_sees_filter_labels(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            sources = root / "sources.toml"
            sources.write_text(
                "\n".join(
                    f'[[sources]]\nkey = "{key}"\nenabled = true\ncollector = "{key}"\n'
                    for key in ("test_order_incidents", "test_order_losses", "test_order_firmographics")
                ),
                encoding="utf-8",
            )
            result = run_live(sources, root / "db.sqlite", TAXONOMY, environment={}, filters_path=FILTERS)
        self.assertEqual(result["failed"], {})
        self.assertEqual(OrderLosses.seen, {"Huge Co": "No", "Mid Size Co": "Yes"})
        self.assertEqual(OrderLosses.to_enrich, ["Mid Size Co"])


if __name__ == "__main__":
    unittest.main()
