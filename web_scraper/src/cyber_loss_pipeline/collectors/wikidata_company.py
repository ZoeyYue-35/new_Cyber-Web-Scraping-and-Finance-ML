"""Stage C0: tag each company (type, country, SEC CIK, EIN) from Wikidata.

Step 1 of the standard enrichment flow (docs/standard_enrichment_flow.md). It
runs before any revenue lookup so that:

* companies registered outside the US get their country and fail the US filter
  right away (no revenue lookup needed);
* the SEC step can use the CIK recorded on Wikidata when the name alone does
  not match a filer;
* the ProPublica step knows which companies are nonprofits, and their EIN.

Which Wikidata item: only the one behind the company's own Wikipedia article,
as linked from the starting point (feature ``wikipedia_title``, set by the
Wikipedia collector). There is no name search: names such as "Meta" or
"Apollo" match many items, and a wrong match would set a wrong country. Items
that are an event ("23andMe data leak") or a person are not used.

What is written (company features, read by the filter and the A-Z export):
    country            "USA" for Q30, else the country's English label (P17)
    company_type       public / private / nonprofit / government (P31, P414, P5531)
    sec_cik            P5531 (used by sec_company_facts when the name does not match)
    ein                P1297 (used by propublica_990)
    wikidata_id        the item, for the reviewer
Parents (P127 owned by / P749 parent organization) are recorded in ``raw`` as
a hint only: Wikidata does not say whether the owner was the owner at the time
of the breach, so the parent's revenue is not used automatically.

Requests: en.wikipedia.org (article -> item, redirects followed) and
www.wikidata.org (items, country labels), 50 at a time, no key needed.
``cache_path`` may point to a saved JSON {"titles": {title: qid}, "entities":
{qid: {...}}, "labels": {qid: label}}; live requests are made only for
titles that are not in it.

sources.toml::

    [[sources]]
    key = "wikidata_company"
    name = "Wikidata company tags (C0)"
    enabled = true
    collector = "wikidata_company"
    # cache_path = "research/wikipedia/wikidata_cache.json"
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

WIKIPEDIA_API = "https://en.wikipedia.org/w/api.php"
WIKIDATA_API = "https://www.wikidata.org/w/api.php"
USER_AGENT = "cyber-loss-pipeline/0.1 (Columbia University research project; python-urllib)"
WEB_SCRAPER_ROOT = Path(__file__).resolve().parents[3]
BATCH = 50
PROPERTIES = ("P31", "P17", "P414", "P5531", "P1297", "P127", "P749", "P1454")

# Item classes (P31) that are not a company page.
EVENT_OR_PERSON = {"Q5", "Q1172486", "Q2904148", "Q4071928", "Q123684261", "Q28914147", "Q59193", "Q13406463"}
NONPROFIT = {"Q163740", "Q1194093", "Q240625", "Q18325436", "Q745877", "Q3918", "Q16917", "Q1774898"}
GOVERNMENT = {"Q327333", "Q2659904", "Q28821169", "Q3957", "Q110376455", "Q5189488", "Q192350"}
PUBLIC_COMPANY = "Q891723"
USA = "Q30"


@register("wikidata_company")
class WikidataCompanyCollector(Collector):
    stage = STAGE_ENRICHMENT
    enrichment_step = "C0"

    @classmethod
    def from_config(cls, source, context):
        cache = {}
        cache_path = source.get("cache_path")
        if cache_path:
            path = Path(cache_path)
            if not path.is_absolute():
                path = WEB_SCRAPER_ROOT / path
            if not path.exists():
                raise SkipSource(f"Wikidata cache not found: {path}")
            cache = json.loads(path.read_text(encoding="utf-8"))
        return cls(context.incident_companies, cache=cache, offline=bool(source.get("offline", False)),
                   delay_seconds=float(source.get("delay_seconds", 1)))

    def __init__(self, companies, cache: dict | None = None, offline: bool = False,
                 delay_seconds: float = 1, sleep=time.sleep) -> None:
        self.companies = companies
        self.cache = {"titles": {}, "entities": {}, "labels": {}, **(cache or {})}
        self.offline = offline
        self.delay_seconds = delay_seconds
        self._sleep = sleep
        self.skipped_rows = 0
        self.skipped_reasons: list[str] = []

    def collect(self) -> Iterator[SourceRecord]:
        self.skipped_rows = 0
        self.skipped_reasons = []
        wanted = [c for c in self.companies if (c.get("features") or {}).get("wikipedia_title") and c.get("incidents")]
        titles = sorted({c["features"]["wikipedia_title"] for c in wanted})
        self._resolve_titles(titles)
        self._load_entities({self.cache["titles"].get(t) for t in titles} - {None})
        countries = {first(e.get("P17")) for e in self.cache["entities"].values()}
        self._load_labels({q for q in countries if q and q not in self.cache["labels"]})
        for company in wanted:
            title = company["features"]["wikipedia_title"]
            qid = self.cache["titles"].get(title)
            entity = self.cache["entities"].get(qid or "")
            if not entity:
                self._skip(f"{company['company_name']}: no Wikidata item for article {title!r}")
                continue
            classes = set(entity.get("P31", []))
            if classes & EVENT_OR_PERSON:
                self._skip(f"{company['company_name']}: {title!r} is an event or a person, not the company")
                continue
            features = tags(entity, self.cache["labels"])
            features["wikidata_id"] = qid
            yield SourceRecord.from_mapping(
                {
                    "source_name": "wikidata_company",
                    "source_record_id": stable_identifier("wikidata", qid, company["company_key"]),
                    "incident_id": company["incidents"][0]["incident_id"],
                    "source_url": f"https://www.wikidata.org/wiki/{qid}",
                    "company_name": company["company_name"],
                    "company_features": features,
                    "raw": {
                        "wikipedia_title": title,
                        "label": entity.get("label"),
                        "instance_of": sorted(classes),
                        "owned_by": entity.get("P127", []),
                        "parent_organization": entity.get("P749", []),
                        "note": "Owner / parent are hints only: Wikidata does not say who owned it at the breach.",
                    },
                }
            )

    # ------------------------------------------------------------- loading
    def _resolve_titles(self, titles: list[str]) -> None:
        todo = [t for t in titles if t not in self.cache["titles"]]
        for chunk in _chunks(todo):
            data = self._get(WIKIPEDIA_API, {
                "action": "query", "prop": "pageprops", "ppprop": "wikibase_item", "redirects": "1",
                "titles": "|".join(chunk), "format": "json", "formatversion": "2",
            })
            if data is None:
                return
            query = data.get("query", {})
            renamed = {}
            for step in query.get("normalized", []) + query.get("redirects", []):
                renamed[step["from"]] = step["to"]
            by_title = {p["title"]: (p.get("pageprops") or {}).get("wikibase_item") for p in query.get("pages", [])}
            for title in chunk:
                final = title
                while final in renamed:
                    final = renamed[final]
                self.cache["titles"][title] = by_title.get(final)

    def _load_entities(self, qids: set[str]) -> None:
        todo = sorted(q for q in qids if q not in self.cache["entities"])
        for chunk in _chunks(todo):
            data = self._get(WIKIDATA_API, {
                "action": "wbgetentities", "ids": "|".join(chunk), "props": "labels|claims",
                "languages": "en", "format": "json",
            })
            if data is None:
                return
            for qid, raw in data.get("entities", {}).items():
                self.cache["entities"][qid] = compact_entity(raw)

    def _load_labels(self, qids: set[str]) -> None:
        for chunk in _chunks(sorted(qids)):
            data = self._get(WIKIDATA_API, {
                "action": "wbgetentities", "ids": "|".join(chunk), "props": "labels",
                "languages": "en", "format": "json",
            })
            if data is None:
                return
            for qid, raw in data.get("entities", {}).items():
                label = raw.get("labels", {}).get("en", {}).get("value")
                if label:
                    self.cache["labels"][qid] = label

    def _get(self, url: str, params: dict) -> dict | None:
        if self.offline:
            return None
        query = "&".join(f"{key}={quote(str(value), safe='|')}" for key, value in params.items())
        self._sleep(self.delay_seconds)
        request = Request(f"{url}?{query}", headers={"User-Agent": USER_AGENT})
        return json.loads(fetch_bytes(request).decode("utf-8"))

    def _skip(self, reason: str) -> None:
        self.skipped_rows += 1
        self.skipped_reasons.append(reason)


# ---------------------------------------------------------------------- parsing
def compact_entity(raw: dict) -> dict:
    """wbgetentities item -> {"label": ..., "P31": [qid, ...], "P5531": ["0000837465"], ...}."""
    out: dict = {"label": raw.get("labels", {}).get("en", {}).get("value")}
    for prop in PROPERTIES:
        values = []
        for claim in raw.get("claims", {}).get(prop, []):
            if claim.get("rank") == "deprecated":
                continue
            value = (claim.get("mainsnak", {}).get("datavalue") or {}).get("value")
            if isinstance(value, dict) and "id" in value:
                values.append(value["id"])
            elif isinstance(value, str):
                values.append(value)
        if values:
            out[prop] = list(dict.fromkeys(values))
    return out


def tags(entity: dict, labels: dict[str, str]) -> dict:
    """Company features from a compact item."""
    classes = set(entity.get("P31", [])) | set(entity.get("P1454", []))
    features: dict = {"company_type": company_type(entity, classes)}
    country = first(entity.get("P17"))
    if country == USA:
        features["country"] = "USA"
    elif country and labels.get(country):
        features["country"] = labels[country]
    if entity.get("P5531"):
        features["sec_cik"] = int(entity["P5531"][0])
    if entity.get("P1297"):
        features["ein"] = str(entity["P1297"][0]).replace("-", "")
    return features


def company_type(entity: dict, classes: set[str]) -> str:
    if classes & GOVERNMENT:
        return "government"
    if classes & NONPROFIT:
        return "nonprofit"
    if entity.get("P414") or PUBLIC_COMPANY in classes:
        return "public"
    return "private"


def first(values):
    return values[0] if values else None


def _chunks(items: list) -> Iterator[list]:
    for start in range(0, len(items), BATCH):
        yield items[start:start + BATCH]
