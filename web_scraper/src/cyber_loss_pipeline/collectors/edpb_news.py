"""Stage A starting point #7: European data protection authorities, via the EDPB news list.

Why this page and not the EDPB "Register of final one-stop-shop decisions":
the register (about 1,600 decisions) gives a decision id, date, lead authority,
GDPR articles and outcome, but no company name and no fine amount (the PDFs
are often redacted). The EDPB news list republishes the national authorities'
press releases ("National News", "One-Stop-Shop News"), and their titles
usually name the company and the fine:

    "Italian DPA fines Meta EUR 805 million for unlawful access to ..."
    "Irish Data Protection Commission fines MTCH EUR 11 million following ..."

What one item gives (template column in brackets):
    company named in the title [A], authority country, decision / press date
    [W, see note], fine amount and currency [R], "GDPR (<country> DPA)" [S],
    link to the press release [Y].

Note on dates: the title has the date of the decision or press release, not
of the breach. Column W holds that date; the breach is usually 1-3 years
earlier and is in the press release text.

Country (column F): the fined body is taken to be registered in the
authority's country (a GDPR fine is addressed to the local establishment),
so European companies fail the US filter instead of staying "Unknown". Fines
against EU subsidiaries of US groups are matched to the US parent through
the SEC alias file, and the parent's US address and revenue are used.

Not every item is a company: some fine "a company", "a private individual",
"a municipality". Those are kept with ``named = false`` in ``raw`` so the
enrichment steps can skip them, and named with their country ("a company [Italy]")
so that unnamed bodies in different countries are not merged into one. Most fined companies are European, so few
will pass the US filter; the useful rows are EU fines against US companies.

Data access: plain HTML pages, no key. The site answers fast requests with a
"Server inaccessibility" page (HTTP 200), so pages are fetched with a pause
(``delay_seconds``, default 4) and retried with longer and longer pauses (up
to 3 minutes). A full run of about 15 pages can take 20-30 minutes; the weekly
run first compares page 1 with last week and stops if nothing is new.

config/sources.d/edpb.toml::

    [[sources]]
    key = "edpb_news"
    name = "EDPB news: national data protection authority fines"
    enabled = true
    collector = "edpb_news"
    # optional:
    # news_types = [2, 3]        # 2 = National News, 3 = One-Stop-Shop News
    # only_fines = true          # keep items whose title says "fine(s/d)"
    # delay_seconds = 4
    # retries = 5                # tries per page before skipping it
    # data_url = "research/edpb/edpb_news_saved.html"   # a saved copy
"""
from __future__ import annotations

import hashlib
import re
import time
from collections.abc import Iterator
from pathlib import Path
from urllib.parse import unquote, urlparse
from urllib.request import Request

from ..models import SourceRecord
from ..normalization import stable_identifier
from .base import STAGE_INCIDENT_LIST, Collector, register
from .http import fetch_bytes

SITE = "https://www.edpb.europa.eu"
LIST_URL = SITE + "/news_en?type%5B{type}%5D={type}&page={page}"
NEWS_TYPES = {2: "National News", 3: "One-Stop-Shop News"}
USER_AGENT = "cyber-loss-pipeline/0.1 (Columbia University research project; python-urllib)"
WEB_SCRAPER_ROOT = Path(__file__).resolve().parents[3]
MAX_PAGES = 60
MAX_FAILED_PAGES_IN_A_ROW = 6


class PageUnavailable(RuntimeError):
    """A list page kept answering with the site's error page."""

COUNTRY_NAMES = {
    "at": "Austrian", "be": "Belgian", "bg": "Bulgarian", "hr": "Croatian", "cy": "Cypriot",
    "cz": "Czech", "dk": "Danish", "ee": "Estonian", "fi": "Finnish", "fr": "French",
    "de": "German", "gr": "Hellenic", "el": "Hellenic", "hu": "Hungarian", "ie": "Irish",
    "it": "Italian", "lv": "Latvian", "lt": "Lithuanian", "lu": "Luxembourg", "mt": "Maltese",
    "nl": "Dutch", "pl": "Polish", "pt": "Portuguese", "ro": "Romanian", "sk": "Slovak",
    "si": "Slovenian", "es": "Spanish", "se": "Swedish", "no": "Norwegian", "is": "Icelandic",
    "li": "Liechtenstein",
}
COUNTRY_OF_AUTHORITY = {
    "at": "Austria", "be": "Belgium", "bg": "Bulgaria", "hr": "Croatia", "cy": "Cyprus",
    "cz": "Czech Republic", "dk": "Denmark", "ee": "Estonia", "fi": "Finland", "fr": "France",
    "de": "Germany", "gr": "Greece", "el": "Greece", "hu": "Hungary", "ie": "Ireland", "it": "Italy",
    "lv": "Latvia", "lt": "Lithuania", "lu": "Luxembourg", "mt": "Malta", "nl": "Netherlands",
    "pl": "Poland", "pt": "Portugal", "ro": "Romania", "sk": "Slovakia", "si": "Slovenia", "es": "Spain",
    "se": "Sweden", "no": "Norway", "is": "Iceland", "li": "Liechtenstein",
}
# Sorts before every real date, so a dated source always overrides the tag.
UNDATED_TAG = "0001-01-01"
_ADJECTIVE_TO_COUNTRY = {adj: COUNTRY_OF_AUTHORITY[code] for code, adj in COUNTRY_NAMES.items()
                         if code in COUNTRY_OF_AUTHORITY}
_ADJECTIVE_TO_COUNTRY.update({"Greek": "Greece", "Czech": "Czech Republic"})
_AUTHORITY_IN_TITLE = re.compile(
    r"\b(" + "|".join(sorted(map(re.escape, _ADJECTIVE_TO_COUNTRY), key=len, reverse=True)) + r")\s+"
    r"(?:Data Protection|DPA|SA\b|Supervisory|Authority|Commission)"
)
_FINE_WORD = re.compile(r"\bfin(?:e|es|ed|ing)\b|\bsanction(?:s|ed)?\b", re.IGNORECASE)
_AMOUNT = re.compile(
    r"(EUR|€|NOK|SEK|DKK|PLN|ISK|CZK|HUF|RON|BGN|CHF|GBP)\s*"
    r"(\d[\d\s.,]*\d|\d)\s*(million|billion|thousand)?",
    re.IGNORECASE,
)
# Amount written before the currency: "4 935 €", "2 700 EUR".
_AMOUNT_AFTER = re.compile(
    r"(\d[\d\s.,]*\d|\d)\s*(million|billion|thousand)?\s*(€|EUR|euros?)(?![A-Za-z])",
    re.IGNORECASE,
)
_SCALE = {"thousand": 1_000, "million": 1_000_000, "billion": 1_000_000_000}
# Words that open a description, not a company name ("fines a company", "fines courier company").
_GENERIC_FIRST = {
    "a", "an", "the", "two", "three", "four", "several", "private", "medical", "company",
    "companies", "controller", "individual", "municipality", "hospital", "school",
}
_NAME_STOP = re.compile(
    r"(?i:\s+(?:EUR|€|NOK|SEK|DKK|PLN|ISK|CZK|HUF|RON|BGN|CHF|GBP)\b)"
    r"|(?i:\s+(?:for|over|following|after|due to|in|because|regarding|concerning|with|and imposes|"
    r"and orders|that|who|which|when|where|by|approximately|about|around|nearly|almost)\b)"
    r"|\s+and\s+(?=EUR|€|\d)|\s+\d|\.\s+(?=[A-Z])|[,:;]"
)


@register("edpb_news")
class EdpbNewsCollector(Collector):
    stage = STAGE_INCIDENT_LIST

    @classmethod
    def from_config(cls, source, context):
        data_url = source.get("data_url")
        if data_url and "://" not in data_url:
            path = Path(data_url)
            if not path.is_absolute():
                path = WEB_SCRAPER_ROOT / path
            data_url = path.as_uri()
        return cls(
            data_url=data_url,
            news_types=tuple(int(t) for t in source.get("news_types", (2, 3))),
            only_fines=bool(source.get("only_fines", True)),
            delay_seconds=float(source.get("delay_seconds", 4)),
            retries=int(source.get("retries", 5)),
        )

    @classmethod
    def probe_version(cls, source):
        """Hash of the newest titles on page 1 of each news type (or of a saved copy)."""
        data_url = source.get("data_url")
        if data_url:
            path = _local_path(data_url)
            return "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest() if path else None
        collector = cls.from_config(source, None)
        digest = hashlib.sha256()
        for news_type in collector.news_types:
            html = collector._fetch_page(news_type, 0)
            for item in parse_cards(html):
                digest.update(f"{item['href']}|{item['title']}|{item['date']}\n".encode("utf-8"))
        return "titles:" + digest.hexdigest()[:24]

    def __init__(self, data_url: str | None = None, news_types=(2, 3), only_fines: bool = True,
                 delay_seconds: float = 4, retries: int = 5, sleep=time.sleep) -> None:
        self.data_url = data_url
        self.news_types = tuple(news_types)
        self.only_fines = only_fines
        self.delay_seconds = delay_seconds
        self.retries = max(1, retries)
        self._sleep = sleep
        self.failed_pages: list[str] = []
        self.skipped_rows = 0
        self.skipped_reasons: list[str] = []

    # ------------------------------------------------------------------ collect
    def collect(self) -> Iterator[SourceRecord]:
        self.skipped_rows = 0
        self.skipped_reasons = []
        self.failed_pages = []
        seen: set[str] = set()
        for item in self._items():
            key = item["href"] or item["title"]
            if key in seen:  # an item can be both National and One-Stop-Shop news
                continue
            seen.add(key)
            if self.only_fines and not _FINE_WORD.search(item["title"]):
                continue
            record = self._record(item)
            if record is not None:
                yield record

    def _items(self) -> Iterator[dict]:
        if self.data_url:
            request = Request(self.data_url, headers={"User-Agent": USER_AGENT})
            yield from parse_cards(fetch_bytes(request).decode("utf-8"))
            return
        for news_type in self.news_types:
            seen: set[str] = set()
            failed_in_a_row = 0
            for page in range(MAX_PAGES):
                if page:
                    self._sleep(self.delay_seconds)
                try:
                    html = self._fetch_page(news_type, page)
                except PageUnavailable as exc:
                    # Some list pages answer only with the site's error page (seen on
                    # 2026-12-19 for National News pages 3-6). Skip them and go on.
                    self._skip(str(exc))
                    self.failed_pages.append(f"type {news_type} page {page}")
                    failed_in_a_row += 1
                    if failed_in_a_row >= MAX_FAILED_PAGES_IN_A_ROW:
                        break
                    continue
                failed_in_a_row = 0
                cards = parse_cards(html)
                new = [card for card in cards if (card["href"] or card["title"]) not in seen]
                # Past the last page the site repeats the last page instead of
                # returning an empty one, so stop when a page brings nothing new.
                if not new:
                    break
                seen.update(card["href"] or card["title"] for card in new)
                yield from new

    def _fetch_page(self, news_type: int, page: int) -> str:
        url = LIST_URL.format(type=news_type, page=page)
        for attempt in range(self.retries):
            html = fetch_bytes(Request(url, headers={"User-Agent": USER_AGENT})).decode("utf-8")
            if "Server inaccessibility" not in html:
                return html
            if attempt + 1 < self.retries:
                # Throttling can last a few minutes: wait 8, 16, 32 ... up to 180 seconds.
                self._sleep(min(self.delay_seconds * 2 ** (attempt + 1), 180))
        raise PageUnavailable(f"EDPB answered 'Server inaccessibility' {self.retries} times for {url}")

    def _record(self, item: dict) -> SourceRecord | None:
        title = item["title"]
        company, named = company_from_title(title)
        if not company:
            self._skip(f"no company in title: {title}")
            return None
        amount, currency, amount_text = parse_fine(title)
        country = (item["countries"] or [None])[0]
        authority = f"{COUNTRY_NAMES.get(country, (country or '').upper())} DPA".strip()
        date = (item["date"] or "")[:10] or None
        url = SITE + item["href"] if item["href"] and item["href"].startswith("/") else item["href"]
        losses = []
        if amount is not None:
            losses.append(
                {
                    "amount": amount,
                    "currency": currency,
                    "reported_term": "Regulatory fine",
                    "amount_type": "fine",
                    "regulation": f"GDPR ({authority})",
                    "evidence_text": title,
                    "evidence_locator": "EDPB news title",
                    "observation_date": date,
                    "classification_confidence": "high" if named else "medium",
                }
            )
        # Country rule: a GDPR fine is addressed to the body established in the
        # authority's country, so that is its registered country. A fined EU
        # subsidiary of a US group is matched to the parent by the SEC alias file;
        # the SEC step then records the parent's US address and revenue, which
        # takes precedence (newer, dated snapshot) over this undated tag.
        features = {}
        registered = COUNTRY_OF_AUTHORITY.get(country) or country_from_title(title)
        if not named and registered:
            # Unnamed bodies ("a company") in different countries are different
            # bodies: keep them apart so each keeps its own country.
            company = f"{company} [{registered}]"
        if registered:
            # Lowest-priority date: any dated source (the SEC filing of a US parent)
            # overrides this country.
            features = {"country": registered, "as_of_date": UNDATED_TAG}
        return SourceRecord.from_mapping(
            {
                "source_name": "edpb_news",
                "source_record_id": stable_identifier("edpb", item["href"] or title, length=24),
                "source_url": url or SITE + "/news_en",
                "company_name": company,
                "event": title,
                "incident_date": date,
                "published_date": date,
                "incident_type": "GDPR fine (EDPB news)",
                "losses": losses,
                "company_features": features,
                "raw": {
                    "title": title,
                    "news_type": item["type"],
                    "authority_countries": item["countries"],
                    "named": named,
                    "fine_text": amount_text,
                    "date_kind": "decision or press-release date, not the breach date",
                },
            }
        )

    def _skip(self, reason: str) -> None:
        self.skipped_rows += 1
        self.skipped_reasons.append(reason)


# ---------------------------------------------------------------------- parsing
def country_from_title(title: str) -> str | None:
    """Authority's country when the card has no flag: "French SA fined KASPR" -> France."""
    if re.search(r"\bCNIL\b", title):
        return "France"
    match = _AUTHORITY_IN_TITLE.search(title)
    return _ADJECTIVE_TO_COUNTRY[match.group(1)] if match else None


def parse_cards(html: str) -> list[dict]:
    """Items on one EDPB news list page: type, countries, title, link, date."""
    from bs4 import BeautifulSoup  # imported here so other collectors work without bs4

    soup = BeautifulSoup(html, "html.parser")
    items = []
    for card in soup.select(".node-article-card"):
        title_el = card.select_one(".node-article-card__title")
        if title_el is None:
            continue
        link = card.find("a", href=True)
        time_el = card.find("time")
        type_el = card.select_one(".node-article-card__news-type")
        items.append(
            {
                "type": type_el.get_text(" ", strip=True) if type_el else None,
                "countries": [c.get_text(strip=True).lower() for c in card.select(".member-country-token__code")],
                "title": " ".join(title_el.get_text(" ", strip=True).split()),
                "href": link["href"] if link else None,
                "date": time_el.get("datetime") if time_el else None,
            }
        )
    return items


_AUTHORITY = r"(?:DPA|SA|CNIL|Authority|Commission|Garante|AEPD|Datatilsynet|IMY)"
_FINE_OF = r"(?:of\s+[^A-Za-z]*(?:(?:million|billion)\s*)?(?:(?:€|EUR|euros?)[^A-Za-z]*)?)?"
_I = re.IGNORECASE
_WHO_PATTERNS = (
    # "X DPA fines Meta EUR 805 million" (not "fines of ...", "fines in the amount of ...")
    re.compile(r"\bfines\s+(?!of\b|in\b|for\b|on\b|against\b|totall?ing\b|amounting\b)(.+)", _I),
    # "the CNIL fined EXTIA", "Supervisory Authority sanctions Aimag"
    re.compile(_AUTHORITY + r"\s+(?:has\s+)?(?:fined|sanctions|sanctioned)\s+(.+)", _I),
    # "SA imposes fines of 420 000 EUR on Autostrade", "imposes a fine on Clearview"
    re.compile(_AUTHORITY + r"\s+(?:has\s+)?impos(?:es|ed)\b[^.]{0,60}?\bfines?\b[^.]{0,40}?\s(?:on|against)\s+(.+)", _I),
    # "SA issues administrative fine to the University of Agder"
    re.compile(r"\bissues?\b[^.]{0,30}?\bfines?\b[^.]{0,20}?\s(?:to|on|against)\s+(.+)", _I),
    # "pharmacy company Yliopiston Apteekki issued administrative fine", "X receives ... fine"
    re.compile(r"^(.+?)\s+(?:issued|receives|received|given)\b[^.]*\bfines?\b", _I),
    # "administrative fine imposed on Posti", "fine of 2 700 EUR against Specer", "fines on a company"
    re.compile(r"\bfines?\s+(?:imposed\s+)?" + _FINE_OF + r"(?:imposed\s+)?(?:against|on)\s+(.+)", _I),
    # "fine of 17 880 EUR for Commander-in-Chief of the Polish Police" (a name, not a reason)
    re.compile(r"\bfines?\s+" + _FINE_OF + r"(?:for|to)\s+(?!GDPR\b|The\b)((?:an?\s+)?[A-Z].+|an?\s.+)"),
    # "Data breach: France Travail fined EUR 5 000 000"
    re.compile(r"^(.+?)\s+(?:was\s+|is\s+|were\s+|has been\s+)?fined\b", _I),
)


def company_from_title(title: str) -> tuple[str | None, bool]:
    """Who was fined, from a press-release title. Returns (name, named).

    Handles "X DPA fines Meta EUR 805 million ...", "Data breach: France Travail
    fined EUR 5 000 000", "the CNIL fined EXTIA EUR 300 000", "Polish SA:
    administrative fine of 2 700 € against Specer sp. z o.o. ...". ``named`` is
    False for descriptions such as "a company" or "courier company".
    """
    text = title
    while True:  # "Data breach: ...", "French SA: Cookies placed without consent: SHEIN fined ..."
        lead = re.match(r"^([^:]{3,70}):\s+(.+)$", text)
        if not lead or not _FINE_WORD.search(lead.group(2)):
            break
        text = lead.group(2)
    name = None
    for pattern in _WHO_PATTERNS:
        match = pattern.search(text)
        if match:
            name = _NAME_STOP.split(match.group(1), maxsplit=1)[0]
            break
    if name is None:
        return None, False
    name = re.sub(r"\s+(?:a combined|and)$", "", name.strip(" .'\"“”").replace("“", "").replace("”", ""))
    name = re.sub(r"^(?:the\s+)", "", name) if re.match(r"the\s+[A-Z]", name) else name
    if not name:
        return None, False
    first = name.split()[0].lower()
    named = bool(re.match(r"[A-Z0-9]", name)) and first not in _GENERIC_FIRST
    if not named and name[0].islower():
        # "food delivery platform Glovo" -> "Glovo"
        tail = re.search(r"(?<=\s)([A-Z][\w&.'’-]*(?:\s+[A-Z0-9][\w&.'’-]*)*)$", name)
        if tail:
            return tail.group(1), True
    return name, named


def parse_fine(title: str) -> tuple[float | None, str | None, str | None]:
    """First amount in the title: ("EUR 805 million") -> (805000000.0, "EUR", "EUR 805 million")."""
    candidates = [m for m in (_AMOUNT.search(title), _AMOUNT_AFTER.search(title)) if m]
    if not candidates:
        return None, None, None
    match = min(candidates, key=lambda m: m.start())
    if match.re is _AMOUNT:
        symbol, digits, scale_word = match.group(1), match.group(2), match.group(3)
    else:
        digits, scale_word, symbol = match.group(1), match.group(2), match.group(3)
    currency = "EUR" if symbol == "€" or symbol.lower().startswith("euro") else symbol.upper()
    digits = digits.replace(" ", "").replace("\u00a0", "")
    scale = _SCALE.get((scale_word or "").lower(), 1)
    if scale > 1:
        number = float(digits.replace(",", "."))  # "1,7 million" / "1.7 million"
    else:
        number = float(re.sub(r"[.,](?=\d{3}\b)", "", digits).replace(",", "."))
    return number * scale, currency, match.group(0).strip()


def _local_path(data_url: str) -> Path | None:
    if data_url.startswith("file://"):
        return Path(unquote(urlparse(data_url).path))
    if "://" in data_url:
        return None
    path = Path(data_url)
    return path if path.is_absolute() else WEB_SCRAPER_ROOT / path
