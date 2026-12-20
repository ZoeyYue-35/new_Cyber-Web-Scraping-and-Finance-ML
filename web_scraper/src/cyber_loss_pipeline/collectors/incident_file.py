"""Stage A: import a starting point that another script already scraped to a file.

The cheapest way to bring an existing scraper into the pipeline. The scraper can
stay as it is (any language, any structure) as long as it writes one CSV or JSONL
file with one row per incident. This collector reads that file, renames the
columns, and hands the rows to the same enrichment (C0, C1), filter and A-Z export
as the built-in starting points. No Python class has to be written.

``config/sources.d/<source>.toml``::

    [[sources]]
    key = "hhs_ocr"
    name = "U.S. HHS OCR Breach Portal"
    landing_url = "https://ocrportal.hhs.gov/ocr/breach/breach_frontpage.jsf"
    role = "starting_point"
    enabled = true
    collector = "incident_file"
    path = "research/hhs_ocr/latest.csv"          # relative to web_scraper/
    # Optional: run the scraper first (weekly run). Relative to web_scraper/.
    command = ["python", "research/hhs_ocr/scrape.py", "--out", "research/hhs_ocr/latest.csv"]
    command_timeout_seconds = 1800
    # Optional: the file's column name for each pipeline field (default: same name).
    [sources.columns]
    company_name = "Name of Covered Entity"
    incident_date = "Breach Submission Date"
    individuals_affected = "Individuals Affected"
    attack_type = "Type of Breach"

Pipeline fields (only ``company_name`` is required):

* ``company_name``, ``incident_date``, ``published_date``, ``individuals_affected``,
  ``attack_type``, ``data_types_exposed``, ``incident_type``, ``event``
* ``source_url`` (link to the row's own page; default: the source's ``landing_url``)
* ``source_record_id`` (the source's own id; default: a hash of company, date and URL)
* any company feature or lookup key, e.g. ``country``, ``state_or_province``,
  ``revenue`` (with ``as_of_date``, the date the figure is for), ``wikipedia_title``
  (lets C0 use Wikidata), ``sec_cik``, ``ein``
  (``feature_schema.COMPANY_FEATURE_KEYS`` and ``LOOKUP_FEATURE_KEYS``)

Rows without a company name are skipped and counted. Dates are read as ISO
(2024-03-05, 2024-03, 2024), 03/05/2024, 2024/03/05, "March 5, 2024",
"Mar 5, 2024" or "5 March 2024"; ``date_format = "%d.%m.%Y"`` adds another. A date
that cannot be read is left blank (never guessed) and counted.

Weekly runs: without ``command``, the version is the file's SHA-256, so an unchanged
file means no work. With ``command`` the version is unknown until the scraper runs,
so the source always runs; rows that did not change are stored as "unchanged" and
are not enriched again.
"""
from __future__ import annotations

import csv
import hashlib
import json
import re
import subprocess
from collections import Counter
from collections.abc import Iterator, Mapping
from datetime import datetime
from pathlib import Path
from typing import Any

from ..feature_schema import COMPANY_FEATURE_KEYS, LOOKUP_FEATURE_KEYS
from ..models import SourceRecord
from ..normalization import normalize_iso_date, stable_identifier
from .base import STAGE_INCIDENT_LIST, Collector, SkipSource, register

WEB_SCRAPER_ROOT = Path(__file__).resolve().parents[3]

RECORD_FIELDS = (
    "company_name",
    "incident_date",
    "published_date",
    "individuals_affected",
    "attack_type",
    "data_types_exposed",
    "incident_type",
    "event",
    "source_url",
    "source_record_id",
)
FEATURE_FIELDS = tuple(dict.fromkeys(COMPANY_FEATURE_KEYS + LOOKUP_FEATURE_KEYS + ("as_of_date",)))
DATE_FORMATS = ("%B %d, %Y", "%b %d, %Y", "%d %B %Y", "%d %b %Y", "%m/%d/%y")


def _resolve(path: str | Path) -> Path:
    path = Path(path)
    return path if path.is_absolute() else WEB_SCRAPER_ROOT / path


@register("incident_file")
class IncidentFileCollector(Collector):
    stage = STAGE_INCIDENT_LIST

    def __init__(
        self,
        path: str | Path,
        source_name: str,
        landing_url: str | None = None,
        columns: Mapping[str, str] | None = None,
        date_format: str | None = None,
    ) -> None:
        self.path = Path(path)
        self.source_name = source_name
        self.landing_url = landing_url
        self.columns = dict(columns or {})
        unknown = set(self.columns) - set(RECORD_FIELDS) - set(FEATURE_FIELDS)
        if unknown:
            raise ValueError(f"Unknown pipeline field(s) in [sources.columns]: {', '.join(sorted(unknown))}")
        self.date_formats = ((date_format,) if date_format else ()) + DATE_FORMATS
        self.skipped_rows = 0
        self._reasons: Counter[str] = Counter()

    @property
    def skipped_reasons(self) -> list[str]:
        return [f"{reason}: {count}" for reason, count in sorted(self._reasons.items())]

    @classmethod
    def from_config(cls, source, context):
        if not source.get("path"):
            raise SkipSource("Set path = the CSV or JSONL file to import.")
        path = _resolve(source["path"])
        command = source.get("command")
        if command:
            if isinstance(command, str):
                raise ValueError("command must be a list, e.g. [\"python\", \"scrape.py\"]")
            subprocess.run(
                [str(part) for part in command],
                cwd=WEB_SCRAPER_ROOT,
                check=True,
                timeout=int(source.get("command_timeout_seconds", 1800)),
            )
        if not path.exists():
            raise SkipSource(f"File not found: {path}")
        return cls(
            path,
            source_name=source.get("name") or source["key"],
            landing_url=source.get("landing_url"),
            columns=source.get("columns"),
            date_format=source.get("date_format"),
        )

    @classmethod
    def probe_version(cls, source: Mapping[str, Any]) -> str | None:
        if source.get("command") or not source.get("path"):
            return None
        path = _resolve(source["path"])
        if not path.exists():
            return None
        return "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()

    # ------------------------------------------------------------------ reading

    def _rows(self) -> Iterator[dict[str, Any]]:
        if self.path.suffix.lower() in (".jsonl", ".ndjson"):
            with self.path.open(encoding="utf-8") as handle:
                for line in handle:
                    if line.strip():
                        yield json.loads(line)
        elif self.path.suffix.lower() == ".csv":
            with self.path.open(encoding="utf-8-sig", newline="") as handle:
                yield from csv.DictReader(handle)
        else:
            raise ValueError(f"Expected a .csv or .jsonl file, got {self.path.name}")

    def _get(self, row: Mapping[str, Any], field: str) -> str | None:
        value = row.get(self.columns.get(field, field))
        if value is None:
            return None
        text = str(value).strip()
        return text or None

    def _date(self, text: str | None) -> str | None:
        if not text:
            return None
        try:
            return normalize_iso_date(text)
        except ValueError:
            pass
        for pattern in self.date_formats:
            try:
                return datetime.strptime(text, pattern).date().isoformat()
            except ValueError:
                continue
        self._reasons["date left blank (format not recognised)"] += 1
        return None

    def _count(self, text: str | None) -> int | None:
        if not text:
            return None
        digits = re.sub(r"[,\s_]", "", text)
        if digits.isdigit():
            return int(digits)
        self._reasons["individuals_affected left blank (not a whole number)"] += 1
        return None

    def collect(self) -> Iterator[SourceRecord]:
        for row in self._rows():
            company = self._get(row, "company_name")
            if not company:
                self.skipped_rows += 1
                self._reasons["no company name"] += 1
                continue
            incident_date = self._date(self._get(row, "incident_date"))
            url = self._get(row, "source_url") or self.landing_url or self.path.as_uri()
            record_id = self._get(row, "source_record_id") or stable_identifier(
                company, incident_date or self._get(row, "incident_date"), self._get(row, "source_url")
            )
            features = {key: self._get(row, key) for key in FEATURE_FIELDS}
            features = {key: value for key, value in features.items() if value is not None}
            yield SourceRecord(
                source_name=self.source_name,
                source_record_id=record_id,
                source_url=url,
                company_name=company,
                incident_date=incident_date,
                published_date=self._date(self._get(row, "published_date")),
                incident_type=self._get(row, "incident_type"),
                event=self._get(row, "event"),
                individuals_affected=self._count(self._get(row, "individuals_affected")),
                attack_type=self._get(row, "attack_type"),
                data_types_exposed=self._get(row, "data_types_exposed"),
                company_features=features,
                raw=dict(row),
            )
