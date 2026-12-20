"""Stage C collectors that read hand-checked research notes.

Before writing an automatic scraper for revenue or loss amounts, we look up a
few incidents by hand to learn where each template column can be found. Those
findings are saved as JSON Lines files under ``research/<starting point>/`` and loaded by
these collectors, so they go through exactly the same path as an automatic
scraper: attach to the Stage A incident, filters, cost mapping, A-Z export.

One line = one fact sheet from one source::

    {
      "company_name": "Valley Family Health Care, Inc.",   # as on the incident list
      "incident_date": "2026-03-07",          # optional: which incident (else the latest)
      "source_url": "https://...",            # where the facts come from (column Y)
      "retrieved": "2026-12-04",
      "company_features": {"revenue": 36664181, "revenue_period": "FYE 2026-01", ...},
      "individuals_affected": 129048,         # optional notice details (K, L, X)
      "data_types_exposed": "names, SSN, health information",
      "attack_type": "Email account compromise",
      "losses": [{"amount": "1300000", "currency": "USD",
                  "reported_term": "class action settlement", ...}],
      "notes": "free text for the reviewer"
    }

Rules: copy numbers exactly as the source states them; leave a field out when
the source does not say it (never 0); conflicting estimates stay out and are
explained in ``notes``.

sources.toml::

    [[sources]]
    key = "research_firmographics"
    enabled = true
    collector = "research_notes_c1"
    path = "research/wikipedia/c1_firmographics.jsonl"   # relative to web_scraper/

    [[sources]]
    key = "research_losses"
    enabled = true
    collector = "research_notes_c2"
    path = "research/<starting point>/c2_losses.jsonl"
    skip_filtered = true      # default: do not record losses for companies with Z = No
"""
from __future__ import annotations

import json
from collections.abc import Iterator
from pathlib import Path

from ..models import SourceRecord
from ..normalization import normalize_company_name, stable_identifier
from .base import STAGE_ENRICHMENT, Collector, SkipSource, register

WEB_SCRAPER_ROOT = Path(__file__).resolve().parents[3]


class _ResearchNotes(Collector):
    stage = STAGE_ENRICHMENT

    @classmethod
    def from_config(cls, source, context):
        raw_path = source.get("path")
        if not raw_path:
            raise SkipSource("Set path = <jsonl file> for this research source.")
        path = Path(raw_path)
        if not path.is_absolute():
            path = WEB_SCRAPER_ROOT / path
        if not path.exists():
            raise SkipSource(f"Research file not found: {path}")
        companies = (
            context.companies_to_enrich()
            if source.get("skip_filtered", cls.enrichment_step != "C1")
            else context.incident_companies
        )
        return cls(path, source.get("key", cls.__name__), companies)

    def __init__(self, path: Path, source_name: str, companies) -> None:
        self.path = path
        self.source_name = source_name
        self.companies = {company["company_key"]: company for company in companies}
        self.skipped_rows = 0
        self.skipped_reasons: list[str] = []

    def collect(self) -> Iterator[SourceRecord]:
        self.skipped_rows = 0
        self.skipped_reasons = []
        for line_number, line in enumerate(self.path.read_text(encoding="utf-8").splitlines(), start=1):
            if not line.strip() or line.lstrip().startswith("//"):
                continue
            note = json.loads(line)
            company_name = note.get("company_name") or ""
            company = self.companies.get(
                stable_identifier("company", normalize_company_name(company_name))
            )
            if company is None:
                self._skip(line_number, f"{company_name!r} is not on the list for this step")
                continue
            incident = _pick_incident(company.get("incidents", []), note.get("incident_date"))
            if incident is None:
                self._skip(line_number, f"no incident of {company_name!r} on {note.get('incident_date')}")
                continue
            payload = {key: value for key, value in note.items() if key != "notes"}
            yield SourceRecord.from_mapping(
                {
                    "source_name": self.source_name,
                    "source_record_id": stable_identifier(
                        self.source_name, json.dumps(payload, sort_keys=True), length=32
                    ),
                    "incident_id": incident["incident_id"],
                    "source_url": note["source_url"],
                    "company_name": company["company_name"],
                    "published_date": note.get("retrieved"),
                    "individuals_affected": note.get("individuals_affected"),
                    "attack_type": note.get("attack_type"),
                    "data_types_exposed": note.get("data_types_exposed"),
                    "company_features": note.get("company_features") or {},
                    "losses": note.get("losses") or [],
                    "raw": note,
                }
            )

    def _skip(self, line_number: int, reason: str) -> None:
        self.skipped_rows += 1
        self.skipped_reasons.append(f"{self.path.name}:{line_number}: {reason}")


def _pick_incident(incidents, wanted_date):
    if not incidents:
        return None
    if wanted_date:
        for incident in incidents:
            if incident["incident_date"] == wanted_date:
                return incident
        return None
    return incidents[-1]  # latest (list is ordered by incident date)


@register("research_notes_c1")
class ResearchFirmographics(_ResearchNotes):
    """C1: revenue, employees, address, NAICS (+ notice details K / L / X)."""

    enrichment_step = "C1"


@register("research_notes_c2")
class ResearchLosses(_ResearchNotes):
    """C2: loss amounts (settlements, fines, costs), mapped to columns M-T."""

    enrichment_step = "C2"
