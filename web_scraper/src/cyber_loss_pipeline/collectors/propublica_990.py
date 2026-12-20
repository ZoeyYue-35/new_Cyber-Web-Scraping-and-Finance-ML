"""Stage C1: revenue and address for US nonprofits, from IRS Form 990 (ProPublica).

Step 4 of the standard enrichment flow (docs/standard_enrichment_flow.md).
Hospitals, universities, health plans and foundations do not file 10-Ks, but
they file Form 990, which reports total revenue each tax year. ProPublica's
Nonprofit Explorer serves those filings as JSON, free and without a key.

Which companies: those still "Unknown" on the filter and either tagged
``company_type = nonprofit``, or carrying an ``ein`` and not tagged public or
government (tags from the Wikidata step, C0). Companies already decided (for
example outside the US) are skipped.

Which organization:
1. The EIN from Wikidata, when there is one.
2. Otherwise a name search, accepted only if exactly one organization has the
   same name after removing punctuation and legal suffixes (Inc, Corp, ...).
   Hand-checked matches that the strict rule misses go in a notes file
   (research_notes_c1), not here.

Which year: the tax year that matches the incident year, else the nearest
one (the filter's year-gap rule then decides whether it is close enough).

sources.toml::

    [[sources]]
    key = "propublica_990"
    name = "IRS Form 990 via ProPublica Nonprofit Explorer (C1 for nonprofits)"
    enabled = true
    collector = "propublica_990"
    # cache_path = "research/wikipedia/propublica_cache.json"
"""
from __future__ import annotations

import json
import time
from collections.abc import Iterator
from pathlib import Path
from urllib.parse import quote
from urllib.request import Request

from ..models import SourceRecord
from ..normalization import stable_identifier
from .base import STAGE_ENRICHMENT, Collector, SkipSource, register
from .http import fetch_bytes
from .sec_company_facts import normalize_for_match

API = "https://projects.propublica.org/nonprofits/api/v2"
ORG_PAGE = "https://projects.propublica.org/nonprofits/organizations/{ein}"
USER_AGENT = "cyber-loss-pipeline/0.1 (Columbia University research project; python-urllib)"
WEB_SCRAPER_ROOT = Path(__file__).resolve().parents[3]


@register("propublica_990")
class ProPublica990Collector(Collector):
    stage = STAGE_ENRICHMENT
    enrichment_step = "C1"

    @classmethod
    def from_config(cls, source, context):
        cache = {}
        cache_path = source.get("cache_path")
        if cache_path:
            path = Path(cache_path)
            if not path.is_absolute():
                path = WEB_SCRAPER_ROOT / path
            if not path.exists():
                raise SkipSource(f"ProPublica cache not found: {path}")
            cache = json.loads(path.read_text(encoding="utf-8"))
        return cls(context.incident_companies, cache=cache, offline=bool(source.get("offline", False)),
                   delay_seconds=float(source.get("delay_seconds", 1)))

    def __init__(self, companies, cache: dict | None = None, offline: bool = False,
                 delay_seconds: float = 1, sleep=time.sleep) -> None:
        self.companies = companies
        self.cache = {"organizations": {}, "searches": {}, **(cache or {})}
        self.offline = offline
        self.delay_seconds = delay_seconds
        self._sleep = sleep
        self.skipped_rows = 0
        self.skipped_reasons: list[str] = []

    def collect(self) -> Iterator[SourceRecord]:
        self.skipped_rows = 0
        self.skipped_reasons = []
        for company in self.companies:
            features = company.get("features") or {}
            if company.get("filter_status") != "Unknown":
                continue  # already decided (revenue found, or outside the US)
            ein = str(features.get("ein") or "").replace("-", "")
            kind = features.get("company_type")
            if kind in ("public", "government") or (not ein and kind != "nonprofit"):
                continue  # Form 990 is filed by nonprofits; companies have EINs too
            name = company["company_name"]
            try:
                ein = ein or self._ein_by_name(name)
                organization = self._organization(ein) if ein else None
            except Exception as exc:  # one company failing must not stop the others
                self._skip(f"{name}: {exc}")
                continue
            if not organization:
                if ein:
                    self._skip(f"{name}: EIN {ein} not found")
                continue
            for incident in company.get("incidents", []):
                filing = best_filing(organization.get("filings", []), _year(incident.get("incident_date")))
                if not filing:
                    self._skip(f"{name}: no Form 990 with revenue")
                    break
                yield self._record(name, incident, organization, filing)

    def _record(self, name, incident, organization, filing) -> SourceRecord:
        ein = str(organization["ein"])
        address = ", ".join(
            part for part in (organization.get("address"), organization.get("city"),
                              " ".join(p for p in (organization.get("state"), organization.get("zipcode")) if p))
            if part
        )
        features = {
            "revenue": filing["revenue"],
            "revenue_currency": "USD",
            "revenue_period": f"FY{filing['year']} (IRS Form 990 via ProPublica, EIN {ein})",
            "as_of_date": f"{filing['year']}-12-31",
            "country": "USA",
            "state_or_province": organization.get("state"),
            "registered_address": address or None,
            "ein": ein,
            "for_incident_id": incident["incident_id"],
        }
        return SourceRecord.from_mapping(
            {
                "source_name": "propublica_990",
                "source_record_id": stable_identifier("propublica", ein, str(incident["incident_id"])),
                "incident_id": incident["incident_id"],
                "source_url": ORG_PAGE.format(ein=ein),
                "company_name": name,
                "published_date": features["as_of_date"],
                "company_features": {k: v for k, v in features.items() if v not in (None, "")},
                "raw": {"ein": ein, "organization": organization.get("name"), "filing": filing},
            }
        )

    # ------------------------------------------------------------- loading
    def _ein_by_name(self, name: str) -> str | None:
        key = normalize_for_match(name)
        if key not in self.cache["searches"]:
            data = self._get(f"{API}/search.json?q={quote(name)}")
            if data is None:
                return None
            self.cache["searches"][key] = [
                {"ein": str(o.get("ein")), "name": o.get("name"), "state": o.get("state")}
                for o in data.get("organizations", [])
            ]
        same = {o["ein"] for o in self.cache["searches"][key] if normalize_for_match(o.get("name") or "") == key}
        return next(iter(same)) if len(same) == 1 else None

    def _organization(self, ein: str) -> dict | None:
        if ein not in self.cache["organizations"]:
            data = self._get(f"{API}/organizations/{ein}.json")
            if data is None or not data.get("organization"):
                return None
            self.cache["organizations"][ein] = compact_organization(data)
        return self.cache["organizations"][ein]

    def _get(self, url: str) -> dict | None:
        if self.offline:
            return None
        self._sleep(self.delay_seconds)
        request = Request(url, headers={"User-Agent": USER_AGENT})
        return json.loads(fetch_bytes(request).decode("utf-8"))

    def _skip(self, reason: str) -> None:
        self.skipped_rows += 1
        self.skipped_reasons.append(reason)


# ---------------------------------------------------------------------- parsing
def compact_organization(data: dict) -> dict:
    """organizations/{ein}.json -> the fields we use."""
    org = data["organization"]
    filings = []
    for filing in data.get("filings_with_data", []):
        revenue = filing.get("totrevenue")
        year = filing.get("tax_prd_yr")
        if revenue is None or not year:
            continue
        filings.append({"year": int(year), "revenue": float(revenue), "tax_period": filing.get("tax_prd"),
                        "pdf": filing.get("pdf_url")})
    return {
        "ein": org.get("ein") or org.get("strein"),
        "name": org.get("name"),
        "address": org.get("address"),
        "city": org.get("city"),
        "state": org.get("state"),
        "zipcode": org.get("zipcode"),
        "filings": filings,
    }


def best_filing(filings: list[dict], year: int | None) -> dict | None:
    if not filings:
        return None
    if year is None:
        return max(filings, key=lambda f: f["year"])
    return min(filings, key=lambda f: (abs(f["year"] - year), -f["year"]))


def _year(value) -> int | None:
    text = str(value or "")
    return int(text[:4]) if text[:4].isdigit() else None
