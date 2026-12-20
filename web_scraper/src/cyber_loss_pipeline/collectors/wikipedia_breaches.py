"""Stage A starting point #9: Wikipedia "List of data breaches".

Why it is a starting point: unlike a state AG list (company + dates only), each
row already has the number of records, the organization type and the attack
method, plus news references we can follow later for costs.

What one row gives (template column in brackets):
    Entity [A], Year [W, year only], Records [K], Organization type [B, mapped
    to a NAICS sector], Method [X], Sources [Y: first cited news link].

What it does not give: revenue, address, country, costs. Those come from
Stage C1 / C2, and the filter (revenue $10M-$100M, USA) can only be decided
after C1. Most entries are large companies, so expect many "No" once revenue
is known.

Data access: the collector calls the MediaWiki parse API (no key needed) and
reads the HTML of the two tables on the page ("Government" agencies and
companies / other entities). ``data_url`` may also point to a saved copy of the
page HTML or of the API JSON (used by the tests and the offline research run).

config/sources.d/wikipedia.toml::

    [[sources]]
    key = "wikipedia_breaches"
    name = "Wikipedia: List of data breaches"
    enabled = true
    collector = "wikipedia_breaches"
    # optional:
    # data_url = "research/wikipedia/wikipedia_list_of_data_breaches.html"
    # include_government = false   # the agency table (budgets, not revenue)
    # min_year = 2019              # skip older rows
"""
from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Iterator
from pathlib import Path
from urllib.parse import quote, unquote
from urllib.request import Request

from ..models import SourceRecord
from ..normalization import stable_identifier
from .base import STAGE_INCIDENT_LIST, Collector, register
from .http import fetch_bytes

PAGE = "List_of_data_breaches"
PAGE_URL = "https://en.wikipedia.org/wiki/" + PAGE
API_URL = (
    "https://en.wikipedia.org/w/api.php?action=parse&page="
    + PAGE
    + "&prop=text%7Crevid&format=json&formatversion=2"
)
# Wikipedia asks API clients to identify themselves.
USER_AGENT = "cyber-loss-pipeline/0.1 (Columbia University research project; python-urllib)"
WEB_SCRAPER_ROOT = Path(__file__).resolve().parents[3]

# Organization type (as written on Wikipedia) -> NAICS sector code.
# First matching keyword wins; order from specific to general.
ORG_TYPE_TO_NAICS = (
    ("healthcare", "62"), ("hospital", "62"), ("pharmac", "62"), ("genetic", "62"),
    ("bank", "52"), ("financial", "52"), ("insurance", "52"), ("credit", "52"), ("crypto", "52"),
    ("retail", "44"), ("e-commerce", "44"), ("restaurant", "72"), ("hotel", "72"), ("casino", "72"),
    ("gambling", "71"), ("gaming", "71"), ("sports", "71"), ("ticket", "71"),
    ("telecom", "51"), ("web", "51"), ("social network", "51"), ("tech", "51"), ("media", "51"),
    ("hosting", "51"), ("software", "51"), ("dating", "51"), ("online", "51"), ("cloud", "51"),
    ("genealogy", "51"), ("advertising", "54"), ("marketing", "54"), ("consulting", "54"),
    ("security", "54"), ("data broker", "54"), ("data aggregator", "54"), ("background check", "56"),
    ("staffing", "56"), ("education", "61"), ("academic", "61"), ("learning", "61"),
    ("energy", "22"), ("utility", "22"), ("transport", "48"), ("airline", "48"), ("logistic", "48"),
    ("manufactur", "31"), ("automotive", "31"), ("aerospace", "31"), ("non-profit", "81"),
    ("government", "92"), ("military", "92"), ("police", "92"), ("law enforcement", "92"),
)
# The count must open the cell (after an optional hedge word), so years or
# version numbers later in the text are not read as counts.
_NUMBER = re.compile(
    r"^\s*(?:about|approx\.?|approximately|allegedly|over|up to|more than|nearly|around|at least)?\s*"
    r"(\d[\d,\.]*)\s*(million|billion|thousand|m\b|b\b|k\b)?\s*([A-Za-z']*)",
    re.IGNORECASE,
)
_SCALE = {"thousand": 1_000, "k": 1_000, "million": 1_000_000, "m": 1_000_000,
          "billion": 1_000_000_000, "b": 1_000_000_000}
# Counts of things that are not people or records.
_NOT_RECORDS = {"stores", "store", "locations", "location", "victims", "companies", "schools",
                "schools'", "restaurants", "hotels", "documents", "years", "files"}
_SIZE_UNIT = re.compile(r"\b\d[\d,\.]*\s*(GB|TB|MB|terabytes?|gigabytes?)\b", re.IGNORECASE)


@register("wikipedia_breaches")
class WikipediaBreachesCollector(Collector):
    stage = STAGE_INCIDENT_LIST

    @classmethod
    def from_config(cls, source, context):
        data_url = source.get("data_url") or API_URL
        if "://" not in data_url:
            path = Path(data_url)
            if not path.is_absolute():
                path = WEB_SCRAPER_ROOT / path
            data_url = path.as_uri()
        return cls(
            data_url,
            include_government=bool(source.get("include_government", False)),
            min_year=source.get("min_year"),
        )

    @classmethod
    def probe_version(cls, source):
        """Wikipedia revision id of the page (live), or a hash of a saved copy."""
        data_url = source.get("data_url")
        if data_url and ("://" not in data_url or data_url.startswith("file://")):
            if data_url.startswith("file://"):
                from urllib.parse import unquote, urlparse
                path = Path(unquote(urlparse(data_url).path))
            else:
                path = Path(data_url)
            if not path.is_absolute():
                path = WEB_SCRAPER_ROOT / path
            return "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()
        if data_url and data_url != API_URL:
            return None
        request = Request(REVISION_URL, headers={"User-Agent": USER_AGENT})
        payload = json.loads(fetch_bytes(request).decode("utf-8"))
        pages = payload.get("query", {}).get("pages", [])
        revisions = pages[0].get("revisions", []) if pages else []
        return f"revid:{revisions[0]['revid']}" if revisions else None

    def __init__(self, data_url: str = API_URL, include_government: bool = False,
                 min_year: int | None = None) -> None:
        self.data_url = data_url
        self.include_government = include_government
        self.min_year = int(min_year) if min_year else None
        self.skipped_rows = 0
        self.skipped_reasons: list[str] = []
        self.revision: str | None = None

    # ------------------------------------------------------------------ collect
    def collect(self) -> Iterator[SourceRecord]:
        self.skipped_rows = 0
        self.skipped_reasons = []
        from bs4 import BeautifulSoup  # imported here so other collectors work without bs4

        request = Request(self.data_url, headers={"User-Agent": USER_AGENT})
        html = self._load_html(fetch_bytes(request))
        soup = BeautifulSoup(html, "html.parser")
        references = _reference_links(soup)
        tables = soup.find_all("table", class_="wikitable")
        for table in tables:
            header = [cell.get_text(" ", strip=True) for cell in table.find("tr").find_all(["th", "td"])]
            is_government = bool(header) and header[0].lower() == "government"
            if is_government and not self.include_government:
                continue
            columns = {name.lower(): index for index, name in enumerate(header)}
            for row_number, row in enumerate(table.find_all("tr")[1:], start=2):
                cells = row.find_all(["td", "th"])
                if len(cells) != len(header):
                    self._skip(f"{'government' if is_government else 'entity'} table row {row_number}: "
                               f"{len(cells)} cells, expected {len(header)}")
                    continue
                notes = _cited_notes(cells[columns["sources"]])  # before the text strips the [n] markers
                article = None if is_government else entity_article(cells[columns["entity"]])
                values = [_cell_text(cell) for cell in cells]
                if [value.lower() for value in values[: len(header) - 1]] == [h.lower() for h in header[:-1]]:
                    continue  # a repeated header row inside the table
                record = self._record(values, notes, columns, references, is_government, row_number, article)
                if record is not None:
                    yield record

    def _record(self, values, notes, columns, references, is_government, row_number, article=None):
        if is_government:
            government = values[columns["government"]]
            agency = values[columns["agency"]]
            entity = f"{agency} ({government})" if agency and government else agency or government
        else:
            entity = values[columns["entity"]]
        year_text = values[columns["year"]]
        year_match = re.search(r"(19|20)\d\d", year_text)
        if not entity or not year_match:
            self._skip(f"row {row_number}: missing entity or year ({entity!r}, {year_text!r})")
            return None
        year = int(year_match.group(0))
        if self.min_year and year < self.min_year:
            return None
        records_text = values[columns["records"]]
        org_type = values[columns["organization type"]]
        method = values[columns["method"]]
        source_links = list(dict.fromkeys(references[ref] for ref in notes if ref in references))
        naics = org_type_to_naics(org_type)
        features = {"industry": org_type or None, "wikipedia_title": article}
        if naics:
            features["naics_code"] = naics
        record_id = stable_identifier("wikipedia", entity, str(year), records_text, length=24)
        return SourceRecord.from_mapping(
            {
                "source_name": "wikipedia_breaches",
                "source_record_id": record_id,
                "source_url": source_links[0] if source_links else PAGE_URL + "#" + quote(entity),
                "company_name": entity,
                "event": f"{entity} data breach ({year})",
                "incident_date": str(year),
                "incident_type": "Data breach (Wikipedia list)",
                "individuals_affected": parse_records(records_text),
                "data_types_exposed": records_text if re.search(r"[A-Za-z]{4,}", records_text) else None,
                "attack_type": method or None,
                "company_features": {key: value for key, value in features.items() if value},
                "losses": [],
                "raw": {
                    "table": "government" if is_government else "entity",
                    "entity": entity,
                    "year": year_text,
                    "records": records_text,
                    "organization_type": org_type,
                    "method": method,
                    "references": source_links,
                    "wikipedia_page": PAGE_URL,
                    "wikipedia_revision": self.revision,
                },
            }
        )

    def _load_html(self, payload: bytes) -> str:
        text = payload.decode("utf-8", errors="replace")
        if text.lstrip().startswith("{"):
            data = json.loads(text)
            self.revision = str(data.get("parse", {}).get("revid") or "") or None
            parsed = data["parse"]["text"]
            return parsed["*"] if isinstance(parsed, dict) else parsed
        revision = re.search(r"revid (\d+)", text[:500])
        self.revision = revision.group(1) if revision else None
        return text

    def _skip(self, reason: str) -> None:
        self.skipped_rows += 1
        self.skipped_reasons.append(reason)


# ------------------------------------------------------------------- helpers
def entity_article(cell) -> str | None:
    """Title of the English Wikipedia article the entity cell links to, if any.

    Used by the Wikidata step (C0) to find the company's item. Red links,
    citation markers and links to other wikis are ignored.
    """
    for link in cell.find_all("a", href=True):
        href = link["href"]
        if href.startswith("/wiki/") and ":" not in href[6:] and "redlink" not in href:
            return unquote(href[6:].split("#", 1)[0]).replace("_", " ") or None
    return None


def parse_records(text: str | None) -> int | None:
    """'6,400,000' -> 6400000; '1.5 billion' -> 1500000000; 'unknown' / '235 GB' -> None."""
    if not text or _SIZE_UNIT.search(text):
        return None
    match = _NUMBER.search(text)
    if not match:
        return None
    number_text, scale, unit = match.group(1), (match.group(2) or "").lower(), (match.group(3) or "").lower()
    if unit in _NOT_RECORDS:
        return None
    try:
        if scale:
            return int(float(number_text.replace(",", "")) * _SCALE[scale])
        digits = number_text.replace(",", "").rstrip(".")
        if "." in digits:
            return None  # e.g. '2.5' without a unit is ambiguous
        return int(digits)
    except ValueError:
        return None


def org_type_to_naics(org_type: str | None) -> str | None:
    text = (org_type or "").casefold()
    for keyword, naics in ORG_TYPE_TO_NAICS:
        if keyword in text:
            return naics
    return None


def _cell_text(cell) -> str:
    for sup in cell.find_all("sup"):
        sup.extract()  # citation markers like [12]
    return cell.get_text(" ", strip=True)


def _cited_notes(cell) -> list[str]:
    notes = []
    for link in cell.find_all("a", href=True):
        href = link["href"]
        if href.startswith("#cite_note"):
            notes.append(href[1:])
    return notes


def _reference_links(soup) -> dict[str, str]:
    links = {}
    for item in soup.select("ol.references > li[id]"):
        external = item.find("a", class_="external", href=True)
        if external:
            href = external["href"]
            links[item["id"]] = "https:" + href if href.startswith("//") else href
    return links
