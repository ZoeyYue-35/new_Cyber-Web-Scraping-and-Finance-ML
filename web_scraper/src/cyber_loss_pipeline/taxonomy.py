"""Map a source's loss wording to our categories and to the Professor's template columns.

Every row of config/taxonomy_mapping.csv says: "when a source calls a cost
<source_term>, it belongs to <target_category> / <target_subcategory>, which is
column <template_column> of the Professor's Scrape Template".

Two kinds of rows (column ``match_type``):

* ``exact`` (default): the whole reported term must equal ``source_term``
  (case-insensitive). Checked first.
* ``keyword``: ``source_term`` is a word or phrase that may appear anywhere in
  the reported term, e.g. "attorney" in "attorney fees and costs".

Safety rules for keywords:

* A shorter keyword inside a longer matched phrase is ignored
  ("settlement" inside "class action settlement").
* If the remaining keywords point to different template columns
  (e.g. "legal and forensic costs" -> N and O), the amount cannot be split
  automatically, so it goes to human review.
* Rows with ``mapping_status = needs_review`` never auto-classify; they only
  explain why a person has to look at the amount.

Template columns (Scrape Template, Cyber_Loss_Research_Industries.xlsx):
M Business Interruption, N Legal, O Forensic / incident response,
P PR & Communication, Q Hardware replacement, R Fines & Penalties,
T Other Costs per the coverage cost mapping (notification, credit monitoring,
ransom / extortion, data restoration, funds-transfer fraud, ...).
"""
from __future__ import annotations

import csv
import re
from dataclasses import dataclass
from pathlib import Path

UNALLOCATED = "Unallocated Cyber Loss"
TEMPLATE_COST_COLUMNS = ("M", "N", "O", "P", "Q", "R", "T")


@dataclass(frozen=True)
class TaxonomyMatch:
    category: str | None
    subcategory: str | None
    status: str
    notes: str | None = None
    template_column: str | None = None
    matched_terms: tuple[str, ...] = ()


@dataclass(frozen=True)
class _Rule:
    term: str
    match: TaxonomyMatch
    pattern: re.Pattern[str] | None = None


class Taxonomy:
    def __init__(self, rows: list[dict[str, str]]) -> None:
        self._exact: dict[str, TaxonomyMatch] = {}
        self._keywords: list[_Rule] = []
        self._canonical_pairs: set[tuple[str, str | None]] = set()
        self._template_by_pair: dict[tuple[str, str | None], str] = {}
        self.rows = rows

        for row in rows:
            source_term = (row.get("source_term") or "").strip()
            if not source_term:
                continue
            category = (row.get("target_category") or "").strip() or None
            subcategory = (row.get("target_subcategory") or "").strip() or None
            status = (row.get("mapping_status") or "").strip()
            column = (row.get("template_column") or "").strip().upper() or None
            if column and column not in TEMPLATE_COST_COLUMNS:
                raise ValueError(
                    f"taxonomy row {source_term!r}: template_column must be one of "
                    f"{', '.join(TEMPLATE_COST_COLUMNS)} or blank, got {column!r}"
                )
            match_type = (row.get("match_type") or "exact").strip().casefold() or "exact"
            match = TaxonomyMatch(
                category,
                subcategory,
                status,
                (row.get("notes") or "").strip() or None,
                column,
                (source_term,),
            )
            if match_type == "keyword":
                pattern = re.compile(r"\b" + re.escape(source_term) + r"\b", re.IGNORECASE)
                self._keywords.append(_Rule(source_term, match, pattern))
            elif match_type == "exact":
                self._exact[source_term.casefold()] = match
            else:
                raise ValueError(f"taxonomy row {source_term!r}: unknown match_type {match_type!r}")

            if status == "canonical" and category:
                self._canonical_pairs.add((category, subcategory))
                if column:
                    self._template_by_pair[(category, subcategory)] = column

    @classmethod
    def from_csv(cls, path: str | Path) -> "Taxonomy":
        with Path(path).open(newline="", encoding="utf-8-sig") as handle:
            return cls(list(csv.DictReader(handle)))

    @property
    def categories(self) -> list[str]:
        return sorted({category for category, _ in self._canonical_pairs})

    def template_column(self, category: str | None, subcategory: str | None) -> str | None:
        """Template cost column (M..T) for a category pair, or None if unknown."""
        if not category or category == UNALLOCATED:
            return None
        return self._template_by_pair.get((category, subcategory)) or self._template_by_pair.get(
            (category, None)
        )

    def match(self, reported_term: str | None) -> TaxonomyMatch:
        if not reported_term or not reported_term.strip():
            return TaxonomyMatch(UNALLOCATED, None, "needs_review", "Missing reported loss term")

        exact = self._exact.get(reported_term.strip().casefold())
        if exact is not None:
            return exact

        hits = []
        for rule in self._keywords:
            for found in rule.pattern.finditer(reported_term):
                hits.append((found.start(), found.end(), rule))
        # Drop keywords that sit inside a longer matched phrase.
        kept = [
            (start, end, rule)
            for start, end, rule in hits
            if not any(
                other_start <= start and end <= other_end and (other_end - other_start) > (end - start)
                for other_start, other_end, _ in hits
            )
        ]
        if not kept:
            return TaxonomyMatch(UNALLOCATED, None, "needs_review", "No configured taxonomy mapping")

        terms = tuple(dict.fromkeys(rule.term for _, _, rule in kept))
        review_rules = [rule for _, _, rule in kept if rule.match.status == "needs_review"]
        if review_rules:
            note = review_rules[0].match.notes or "Keyword needs human review"
            return TaxonomyMatch(UNALLOCATED, None, "needs_review", note, None, terms)

        targets = {(rule.match.category, rule.match.subcategory, rule.match.template_column) for _, _, rule in kept}
        columns = {column for _, _, column in targets}
        if len(columns) > 1:
            return TaxonomyMatch(
                UNALLOCATED,
                None,
                "needs_review",
                "Term covers several cost columns ("
                + ", ".join(sorted(str(column) for column in columns))
                + "); split the amount by hand",
                None,
                terms,
            )
        # One column; if categories differ (rare), keep the first rule's category.
        first = kept[0][2].match
        return TaxonomyMatch(
            first.category,
            first.subcategory,
            "keyword",
            first.notes,
            first.template_column,
            terms,
        )

    def validate(self, category: str, subcategory: str | None) -> bool:
        return (category, subcategory) in self._canonical_pairs
