"""The Professor's scraper filters (template column Z, "Meets Scraper Filters?").

Design: filters never delete data. Every incident stays in SQLite; the filter
only adds a label:

* ``Yes``      every rule is checked and passes
* ``No``       at least one rule clearly fails (reason in "Filter Detail")
* ``Unknown``  nothing fails yet, but some input is missing (e.g. no revenue)

Why label instead of delete: Stage A lists have no revenue, so the filter can
only be checked after C1 (firmographics); the rules may still change (the time
window is not confirmed); and a reviewer can see why each row was excluded.
Changing config/filters.toml and re-running ``--mode export`` is enough.

Stage C2/C3 collectors can skip companies whose status is ``No`` via
``RunContext.companies_to_enrich()``.
"""
from __future__ import annotations

import re

import tomllib
from dataclasses import dataclass, field
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any, Mapping

US_COUNTRY_NAMES = {
    "us",
    "u.s.",
    "usa",
    "u.s.a.",
    "united states",
    "united states of america",
}
US_STATE_CODES = {
    "AL", "AK", "AZ", "AR", "CA", "CO", "CT", "DE", "FL", "GA", "HI", "ID", "IL", "IN",
    "IA", "KS", "KY", "LA", "ME", "MD", "MA", "MI", "MN", "MS", "MO", "MT", "NE", "NV",
    "NH", "NJ", "NM", "NY", "NC", "ND", "OH", "OK", "OR", "PA", "RI", "SC", "SD", "TN",
    "TX", "UT", "VT", "VA", "WA", "WV", "WI", "WY", "DC", "PR", "GU", "VI", "AS", "MP",
}

YES, NO, UNKNOWN = "Yes", "No", "Unknown"


@dataclass(frozen=True)
class FilterResult:
    status: str
    detail: str


@dataclass(frozen=True)
class FilterRules:
    revenue_min_usd: Decimal = Decimal("10000000")
    revenue_max_usd: Decimal = Decimal("100000000")
    require_usa: bool = True
    incident_date_from: str | None = None
    incident_date_to: str | None = None
    exclude_naics_prefixes: tuple[str, ...] = field(default_factory=tuple)

    @classmethod
    def from_toml(cls, path: str | Path | None) -> "FilterRules":
        if path is None or not Path(path).exists():
            return cls()
        data = tomllib.loads(Path(path).read_text(encoding="utf-8"))
        revenue = data.get("revenue", {})
        location = data.get("location", {})
        window = data.get("time_window", {})
        industry = data.get("industry", {})
        return cls(
            revenue_min_usd=Decimal(str(revenue.get("min_usd", "10000000"))),
            revenue_max_usd=Decimal(str(revenue.get("max_usd", "100000000"))),
            require_usa=bool(location.get("require_usa", True)),
            incident_date_from=(window.get("incident_date_from") or None),
            incident_date_to=(window.get("incident_date_to") or None),
            exclude_naics_prefixes=tuple(
                str(prefix) for prefix in industry.get("exclude_naics_prefixes", [])
            ),
        )

    # ------------------------------------------------------------------ rules
    def evaluate(
        self,
        features: Mapping[str, Any] | None,
        incident_date: str | None = None,
        check_date: bool = True,
    ) -> FilterResult:
        """Check one incident (company features + incident date)."""
        features = features or {}
        fails: list[str] = []
        missing: list[str] = []
        passes: list[str] = []

        revenue = _decimal(features.get("revenue"))
        currency = (str(features.get("revenue_currency") or "USD")).upper()
        if revenue is None:
            missing.append("revenue unknown")
        elif currency != "USD":
            missing.append(f"revenue in {currency}, needs USD conversion")
        else:
            in_range = self.revenue_min_usd <= revenue <= self.revenue_max_usd
            outside = f"revenue {revenue:,.0f} outside {self.revenue_min_usd:,.0f}-{self.revenue_max_usd:,.0f}"
            gap = _year_gap(features.get("revenue_period"), incident_date)
            if gap is None or abs(gap) <= 1:
                (passes if in_range else fails).append("revenue in range" if in_range else outside)
            else:
                # Revenue is from a year far from the breach (e.g. a 2013 breach, but
                # the first 10-K covers FY2015). Only trust it when the answer could
                # not plausibly flip: already 10x over the cap years later is still
                # "No"; anything else needs the breach-year revenue.
                period = str(features.get("revenue_period") or "").split(" ")[0]
                if gap > 0 and revenue > self.revenue_max_usd * 10:
                    fails.append(f"{outside} ({period}, {gap} years after the breach; 10x over the cap)")
                elif gap < 0 and revenue > self.revenue_max_usd:
                    fails.append(f"{outside} ({period}, {-gap} years before the breach)")
                else:
                    missing.append(
                        f"revenue {revenue:,.0f} is for {period}, {abs(gap)} years "
                        f"{'after' if gap > 0 else 'before'} the breach; need breach-year revenue"
                    )

        if self.require_usa:
            country = usa_status(features.get("country"), features.get("state_or_province"))
            if country is None:
                missing.append("country unknown")
            elif country:
                passes.append("USA")
            else:
                fails.append(f"country is {features.get('country')}")

        naics = str(features.get("naics_code") or "").strip()
        if self.exclude_naics_prefixes and naics:
            if any(naics.startswith(prefix) for prefix in self.exclude_naics_prefixes):
                fails.append(f"NAICS {naics} excluded")

        if check_date and (self.incident_date_from or self.incident_date_to):
            if not incident_date:
                missing.append("incident date unknown")
            elif self.incident_date_from and incident_date < self.incident_date_from:
                fails.append(f"incident date {incident_date} before {self.incident_date_from}")
            elif self.incident_date_to and incident_date > self.incident_date_to:
                fails.append(f"incident date {incident_date} after {self.incident_date_to}")
            else:
                passes.append("date in window")

        if fails:
            return FilterResult(NO, "; ".join(fails + missing))
        if missing:
            return FilterResult(UNKNOWN, "; ".join(missing))
        return FilterResult(YES, "; ".join(passes))


def _year_gap(revenue_period: Any, incident_date: Any) -> int | None:
    """Fiscal year of the revenue minus the incident year ("FY2015 (...)", "2013" -> 2)."""
    period = re.search(r"FY\s?((?:19|20)\d{2})", str(revenue_period or ""))
    incident = re.match(r"((?:19|20)\d{2})", str(incident_date or ""))
    if not period or not incident:
        return None
    return int(period.group(1)) - int(incident.group(1))


def usa_status(country: Any, state: Any = None) -> bool | None:
    """True = USA, False = another country, None = unknown."""
    text = str(country or "").strip().casefold()
    if text:
        return text in US_COUNTRY_NAMES
    if str(state or "").strip().upper() in US_STATE_CODES:
        return True  # a US state code implies a US address
    return None


def _decimal(value: Any) -> Decimal | None:
    if value in (None, ""):
        return None
    try:
        return Decimal(str(value).replace(",", "").replace("$", "").strip())
    except InvalidOperation:
        return None
