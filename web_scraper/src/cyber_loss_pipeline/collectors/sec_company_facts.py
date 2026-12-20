"""Stage C1: revenue, address and industry for US public companies, from SEC EDGAR.

This is what makes "filter first" possible for list sources such as Wikipedia:
most listed entities are large public companies, and their revenue is public
in their 10-K filings. One run labels them Yes / No right away, so Stage C2
(costs) only spends time on companies that can still pass the filter.

How it works, for every company on the incident list:
1. Match the name to a CIK using SEC's company_tickers.json. Matching is
   strict: names are compared after removing punctuation and legal suffixes
   (Inc, Corp, Holdings, ...). A hand-checked alias file comes first; when the
   name matches no CIK (or more than one), the CIK recorded on the Wikidata
   item of the company's own article (step C0, feature ``sec_cik``) is used.
   Otherwise the company is left alone (probably private, foreign or a nonprofit).
2. Read the company's submissions JSON: business address, state, SIC industry.
3. Read the company's XBRL facts: annual revenue (10-K, full fiscal year) for
   the fiscal year that ends in the incident year, else the nearest earlier
   year, else the nearest later year. The period used is kept in
   revenue_period, so a reviewer can see the match.

SEC asks every client to send a User-Agent with a contact e-mail. Set
SEC_USER_AGENT="Your Name your.email@columbia.edu" before running; without it
the source is skipped (not failed).

Name matching is exact (after dropping Inc / Corp / ...) and unique only. An
optional hand-checked ``aliases_path`` CSV adds renamed companies and brands of
a parent (Facebook -> Meta, Instagram -> Meta, TJ Maxx -> TJX).

Offline use: ``cache_path`` may point to a JSON file shaped like
{"tickers": <company_tickers.json>, "companies": {"<cik>": {"submissions": ..., "facts": ...}}}
(the offline research runs use one saved on 2026-12-18). Live requests are made only
for companies missing from the cache.

sources.toml::

    [[sources]]
    key = "sec_company_facts"
    name = "SEC EDGAR company facts (C1 for public companies)"
    enabled = true
    collector = "sec_company_facts"
    # cache_path = "research/wikipedia/sec_cache.json"
    # aliases_path = "config/sec_aliases/*.csv"
"""
from __future__ import annotations

import glob
import json
import re
from collections.abc import Iterator
from pathlib import Path
from urllib.request import Request

from ..filters import US_STATE_CODES
from ..models import SourceRecord
from ..normalization import stable_identifier
from .base import STAGE_ENRICHMENT, Collector, SkipSource, register
from .http import fetch_bytes

TICKERS_URL = "https://www.sec.gov/files/company_tickers.json"
SUBMISSIONS_URL = "https://data.sec.gov/submissions/CIK{cik:010d}.json"
FACTS_URL = "https://data.sec.gov/api/xbrl/companyfacts/CIK{cik:010d}.json"
FILING_INDEX_URL = "https://www.sec.gov/cgi-bin/browse-edgar?action=getcompany&CIK={cik}&type=10-K"
WEB_SCRAPER_ROOT = Path(__file__).resolve().parents[3]

# Revenue tags, most specific first. Banks and insurers often use the later ones.
REVENUE_TAGS = (
    "Revenues",
    "RevenueFromContractWithCustomerExcludingAssessedTax",
    "RevenueFromContractWithCustomerIncludingAssessedTax",
    "SalesRevenueNet",
    "SalesRevenueGoodsNet",
    "SalesRevenueServicesNet",
    "RevenuesNetOfInterestExpense",
    "InterestAndDividendIncomeOperating",
)
LEGAL_SUFFIXES = {
    "inc", "incorporated", "corp", "corporation", "co", "company", "companies", "holdings", "holding",
    "ltd", "limited", "plc", "llc", "lp", "llp", "group", "the", "sa", "nv", "ag", "se", "de", "na",
    "class", "a", "b", "new", "intl", "international",
}


def normalize_for_match(name: str) -> str:
    text = name.casefold().replace("&", " and ")
    text = re.sub(r"\(.*?\)", " ", text)            # "(ChristianDatingForFree.com)"
    text = re.sub(r"[^a-z0-9 ]+", " ", text)
    words = [word for word in text.split() if word not in LEGAL_SUFFIXES]
    return " ".join(words)


@register("sec_company_facts")
class SecCompanyFactsCollector(Collector):
    stage = STAGE_ENRICHMENT
    enrichment_step = "C1"

    @classmethod
    def from_config(cls, source, context):
        cache = None
        cache_path = source.get("cache_path")
        if cache_path:
            path = Path(cache_path)
            if not path.is_absolute():
                path = WEB_SCRAPER_ROOT / path
            if not path.exists():
                raise SkipSource(f"SEC cache not found: {path}")
            cache = json.loads(path.read_text(encoding="utf-8"))
        aliases: dict[str, int] = {}
        for path in alias_files(source.get("aliases_path")):
            aliases.update(load_aliases(path))
        user_agent = context.environment.get("SEC_USER_AGENT")
        if not user_agent and cache is None:
            raise SkipSource('Set SEC_USER_AGENT="Your Name your.email@columbia.edu" to use SEC EDGAR.')
        return cls(context.incident_companies, user_agent=user_agent, cache=cache, aliases=aliases)

    def __init__(
        self,
        companies,
        user_agent: str | None = None,
        cache: dict | None = None,
        aliases: dict[str, int] | None = None,
    ) -> None:
        self.companies = companies
        self.user_agent = user_agent
        self.cache = cache or {}
        # Hand-checked "Wikipedia name -> CIK" (renamed companies, brands of a parent).
        self.aliases = {normalize_for_match(name): cik for name, cik in (aliases or {}).items()}
        self.skipped_rows = 0
        self.skipped_reasons: list[str] = []
        self.matched: dict[str, int] = {}

    def collect(self) -> Iterator[SourceRecord]:
        self.skipped_rows = 0
        self.skipped_reasons = []
        index = build_name_index(self._tickers())
        for company in self.companies:
            name = company["company_name"]
            key = normalize_for_match(name)
            ciks = {self.aliases[key]} if key in self.aliases else index.get(key, set())
            match = "alias file" if key in self.aliases else "exact name"
            wikidata_cik = (company.get("features") or {}).get("sec_cik")
            if len(ciks) != 1 and wikidata_cik:
                # The CIK on the Wikidata item of the company's own article (step C0).
                ciks, match = {int(wikidata_cik)}, "Wikidata CIK"
            if len(ciks) != 1:
                continue  # not a (uniquely named) SEC filer: private, foreign or nonprofit
            cik = next(iter(ciks))
            self.matched[name] = cik
            try:
                submissions = self._json("submissions", cik, SUBMISSIONS_URL.format(cik=cik))
                facts = self._json("facts", cik, FACTS_URL.format(cik=cik))
            except Exception as exc:  # one company failing must not stop the others
                self._skip(f"{name} (CIK {cik}): {exc}")
                continue
            if submissions is None and facts is None:
                self._skip(f"{name} (CIK {cik}): not in the offline cache")
                continue
            for incident in company.get("incidents", []) or [{"incident_id": None, "incident_date": None}]:
                year = _year(incident.get("incident_date"))
                features = company_features(cik, submissions or {}, facts or {}, year)
                if not features:
                    continue
                if incident.get("incident_id"):
                    features["for_incident_id"] = incident["incident_id"]
                yield SourceRecord.from_mapping(
                    {
                        "source_name": "sec_company_facts",
                        "source_record_id": stable_identifier("sec", str(cik), str(incident.get("incident_id"))),
                        "incident_id": incident.get("incident_id"),
                        "source_url": FILING_INDEX_URL.format(cik=cik),
                        "company_name": name,
                        "published_date": features.get("as_of_date"),
                        "company_features": features,
                        "raw": {
                            "cik": cik,
                            "matched_title": (submissions or {}).get("name"),
                            "match": match,
                        },
                    }
                )

    # ------------------------------------------------------------- loading
    def _tickers(self) -> dict:
        if "tickers" in self.cache:
            return self.cache["tickers"]
        return self._fetch(TICKERS_URL)

    def _json(self, kind: str, cik: int, url: str):
        cached = self.cache.get("companies", {}).get(str(cik), {})
        if kind in cached:
            return cached[kind]
        if not self.user_agent:
            return None
        return self._fetch(url)

    def _fetch(self, url: str):
        if not self.user_agent:
            raise SkipSource("SEC_USER_AGENT is not set")
        request = Request(url, headers={"User-Agent": self.user_agent, "Accept-Encoding": "identity"})
        return json.loads(fetch_bytes(request).decode("utf-8"))

    def _skip(self, reason: str) -> None:
        self.skipped_rows += 1
        self.skipped_reasons.append(reason)


# ------------------------------------------------------------------ parsing
def alias_files(setting: str | list[str] | None) -> list[Path]:
    """``aliases_path``: one path, a glob such as ``config/sec_aliases/*.csv``, or a list.

    Relative to web_scraper/. One file per starting point, so adding a source never
    edits another source's aliases.
    """
    if not setting:
        return []
    patterns = [setting] if isinstance(setting, str) else list(setting)
    files: list[Path] = []
    for pattern in patterns:
        if any(char in pattern for char in "*?["):
            base = pattern if Path(pattern).is_absolute() else str(WEB_SCRAPER_ROOT / pattern)
            files.extend(sorted(Path(match) for match in glob.glob(base)))
        else:
            path = Path(pattern)
            files.append(path if path.is_absolute() else WEB_SCRAPER_ROOT / path)
    return files


def load_aliases(path: Path) -> dict[str, int]:
    """CSV with columns company_name, cik (plus sec_title / note for people).

    ``company_name`` is the name as the starting point writes it. Older files call
    that column ``wikipedia_entity``; both are read.
    """
    import csv

    with path.open(encoding="utf-8", newline="") as handle:
        aliases = {}
        for row in csv.DictReader(handle):
            name = row.get("company_name") or row.get("wikipedia_entity")
            if name and row.get("cik"):
                aliases[name.strip()] = int(row["cik"])
        return aliases


def build_name_index(tickers: dict) -> dict[str, set[int]]:
    index: dict[str, set[int]] = {}
    rows = tickers.values() if isinstance(tickers, dict) else tickers
    for row in rows:
        key = normalize_for_match(row["title"])
        if key:
            index.setdefault(key, set()).add(int(row["cik_str"]))
    return index


def annual_revenue(facts: dict, year: int | None) -> tuple[float, str, str] | None:
    """(value, 'FY2023 (10-K, ended 2023-12-31)', tag) for the best fiscal year."""
    gaap = facts.get("facts", {}).get("us-gaap", {})
    by_year: dict[int, tuple[float, str, str]] = {}
    for tag in REVENUE_TAGS:
        for entry in gaap.get(tag, {}).get("units", {}).get("USD", []):
            if entry.get("form") not in {"10-K", "10-K/A"} or not entry.get("start") or not entry.get("end"):
                continue
            start, end = entry["start"], entry["end"]
            days = (_date_number(end) - _date_number(start))
            if not 350 <= days <= 380:
                continue  # a quarter or a partial year
            fiscal_year = int(end[:4])
            if fiscal_year not in by_year:  # earlier tags in REVENUE_TAGS win
                by_year[fiscal_year] = (float(entry["val"]), f"FY{fiscal_year} (10-K, ended {end})", tag)
    if not by_year:
        return None
    if year is None:
        return by_year[max(by_year)]
    if year in by_year:
        return by_year[year]
    earlier = [y for y in by_year if y < year]
    later = [y for y in by_year if y > year]
    return by_year[max(earlier)] if earlier else by_year[min(later)]


def company_features(cik: int, submissions: dict, facts: dict, year: int | None) -> dict:
    features: dict[str, object] = {"company_cik": str(cik)}
    tickers = submissions.get("tickers") or []
    if tickers:
        features["ticker"] = tickers[0]
    business = (submissions.get("addresses") or {}).get("business") or {}
    state = (business.get("stateOrCountry") or "").upper()
    parts = [business.get("street1"), business.get("street2"), business.get("city"),
             " ".join(p for p in (state, business.get("zipCode")) if p)]
    address = ", ".join(p for p in parts if p)
    if address:
        features["registered_address"] = address
    if state:
        features["state_or_province"] = state
        features["country"] = "USA" if state in US_STATE_CODES else (business.get("stateOrCountryDescription") or state)
    if submissions.get("sicDescription"):
        features["industry"] = submissions["sicDescription"]
        features["industry_code"] = f"SIC {submissions.get('sic')}"
    revenue = annual_revenue(facts, year)
    if revenue:
        value, period, tag = revenue
        features["revenue"] = int(value)
        features["revenue_currency"] = "USD"
        features["revenue_period"] = period
        features["as_of_date"] = period.split("ended ")[1].rstrip(")")
        features["revenue_tag"] = tag
    employees = facts.get("facts", {}).get("dei", {}).get("EntityNumberOfEmployees", {}).get("units", {})
    for entries in employees.values():
        if entries:
            features["employees"] = int(entries[-1]["val"])
    return features if len(features) > 1 else {}


def _year(date_text) -> int | None:
    match = re.match(r"(\d{4})", str(date_text or ""))
    return int(match.group(1)) if match else None


def _date_number(text: str) -> int:
    from datetime import date

    year, month, day = (int(part) for part in text[:10].split("-"))
    return date(year, month, day).toordinal()
