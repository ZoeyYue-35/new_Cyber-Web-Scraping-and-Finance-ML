"""Write the Professor's Scrape Template: one row per incident, columns A-Z.

Source of truth stays the SQLite ledger (one row per $ observation). This
module only *summarises* it:

    loss_observations (many rows per incident)
        -> template column via taxonomy (M..T)
        -> sum per incident and column
        -> V = sum of M..R and T (Excel formula)

An amount is counted in a cost column only when all of these hold:
* it is classified (auto-classified by the taxonomy or approved in review),
* its category maps to a template column,
* it is an exact amount (operator "="), in USD, and the latest snapshot,
* for fines (column R): the regulation is named (column S).
Everything else is shown in "Amounts Not Yet Counted ($)" with the reason, so
nothing is silently added or silently lost.

Output workbook (data/processed/incident_template.xlsx):
* "Scrape Template": only incidents with Z = Yes (the deliverable).
* "All Incidents":   every incident, with Z = Yes / No / Unknown and why.
* "Cost Mapping":    the wording -> column table used to classify amounts.
* "How to Read":     short explanation of the rules above.
"""
from __future__ import annotations

import json
import re
import sqlite3
from collections import defaultdict
from decimal import Decimal
from pathlib import Path

from openpyxl import Workbook
from openpyxl.styles import Alignment, Font, PatternFill
from openpyxl.utils import get_column_letter

from .filters import YES, FilterRules, usa_status
from .industries import sector_for_naics
from .storage import incident_company_features, latest_company_features
from .taxonomy import Taxonomy
from .walkthrough import write_walkthrough

TEMPLATE_COLUMNS = (
    ("A", "Company Name"),
    ("B", "Industry (select)"),
    ("C", "NAICS Code"),
    ("D", "Registered Address"),
    ("E", "State (2-letter)"),
    ("F", "Country"),
    ("G", "Annual Revenue ($)"),
    ("H", "# of Employees"),
    ("I", "Total Data Records Stored"),
    ("J", "Types of Records Stored (PII / PCI / PHI)"),
    ("K", "Total Records Hacked / Exposed / Stolen"),
    ("L", "Types of Records Exposed (PII / PCI / PHI)"),
    ("M", "Business Interruption Cost ($)"),
    ("N", "Legal Costs ($)"),
    ("O", "Forensic Costs ($)"),
    ("P", "PR & Communication Costs ($)"),
    ("Q", "Hardware Replacement & Repair Costs ($)"),
    ("R", "Fines & Penalties Paid ($)"),
    ("S", "Regulation(s) Fined Under (e.g. GDPR, NYDFS)"),
    ("T", "Other Costs ($) (per Coverage Cost Mapping)"),
    ("U", "Other Costs: Description"),
    ("V", "Total Known Incident Cost ($)"),
    ("W", "Incident Date"),
    ("X", "Attack Type"),
    ("Y", "Source URL(s)"),
    ("Z", "Meets Scraper Filters?"),
)
EXTRA_COLUMNS = (
    "Incident ID",
    "Filter Detail",
    "Amounts Not Yet Counted ($)",
    "Why Not Counted",
    "Sources",
)
COST_LETTERS = ("M", "N", "O", "P", "Q", "R", "T")
MONEY_LETTERS = set(COST_LETTERS) | {"G", "V"}
COUNT_LETTERS = {"H", "I", "K"}
COLUMN_NAMES = dict(TEMPLATE_COLUMNS)

_DATA_TYPE_HINTS = (
    ("PHI", ("phi", "health", "medical", "patient", "diagnos", "treatment", "insurance id")),
    ("PCI", ("pci", "card", "payment", "cvv")),
    ("PII", ("pii", "ssn", "social security", "name", "address", "driver", "passport", "email",
             "date of birth", "dob", "account", "personal")),
)


def export_incident_template(
    connection: sqlite3.Connection,
    path: Path,
    taxonomy: Taxonomy,
    filters: FilterRules,
) -> Path:
    rows = build_template_rows(connection, taxonomy, filters)
    workbook = Workbook()
    qualifying = workbook.active
    qualifying.title = "Scrape Template"
    _write_rows(qualifying, [row for row in rows if row["Z"] == YES])
    write_walkthrough(workbook.create_sheet("Walkthrough", 1), connection, rows, taxonomy, filters)
    _write_rows(workbook.create_sheet("All Incidents"), rows)
    _write_cost_mapping(workbook.create_sheet("Cost Mapping"), taxonomy)
    _write_how_to_read(workbook.create_sheet("How to Read"), filters)
    workbook.save(path)
    return path


def build_template_rows(
    connection: sqlite3.Connection,
    taxonomy: Taxonomy,
    filters: FilterRules,
) -> list[dict[str, object]]:
    connection.row_factory = sqlite3.Row
    features_by_company = latest_company_features(connection)
    features_by_incident = incident_company_features(connection)

    sources: dict[str, list[sqlite3.Row]] = defaultdict(list)
    for row in connection.execute(
        """
        SELECT incident_id, source_name, source_url, individuals_affected,
               attack_type, data_types_exposed, published_date
        FROM incident_sources
        ORDER BY published_date, source_name
        """
    ):
        sources[row["incident_id"]].append(row)

    costs: dict[str, dict[str, Decimal]] = defaultdict(lambda: defaultdict(Decimal))
    regulations: dict[str, list[str]] = defaultdict(list)
    other_descriptions: dict[str, list[str]] = defaultdict(list)
    not_counted: dict[str, Decimal] = defaultdict(Decimal)
    not_counted_reasons: dict[str, list[str]] = defaultdict(list)
    for loss in connection.execute(
        """
        SELECT l.incident_id, l.amount, l.currency, l.category, l.subcategory,
               l.reported_term, l.operator, l.current_snapshot, l.review_status,
               l.regulation,
               (SELECT MIN(q.reason) FROM review_queue q
                WHERE q.observation_id = l.observation_id AND q.status = 'open') AS review_reason
        FROM loss_observations l
        """
    ):
        if loss["review_status"] == "rejected" or not loss["current_snapshot"]:
            continue
        incident_id = loss["incident_id"]
        column = taxonomy.template_column(loss["category"], loss["subcategory"])
        currency = (loss["currency"] or "USD").upper()
        reason = not_counted_reason(loss, column)
        if reason is not None:
            if loss["amount"] is not None and currency == "USD":
                not_counted[incident_id] += Decimal(loss["amount"])
            _add_unique(not_counted_reasons[incident_id], f"{loss['reported_term']} -> {reason}")
            continue
        costs[incident_id][column] += Decimal(loss["amount"])
        if column == "R":
            _add_unique(regulations[incident_id], loss["regulation"])
        if column == "T":
            _add_unique(
                other_descriptions[incident_id],
                loss["subcategory"] or loss["category"] or loss["reported_term"],
            )

    rows = []
    for incident in connection.execute(
        """
        SELECT incident_id, company_name, company_key, incident_date, incident_type
        FROM incidents
        ORDER BY company_name, incident_date, incident_id
        """
    ):
        incident_id = incident["incident_id"]
        features = {
            **features_by_company.get(incident["company_key"], {}),
            **features_by_incident.get(incident_id, {}),
        }
        incident_sources = sources.get(incident_id, [])
        result = filters.evaluate(features, incident["incident_date"])

        naics = str(features.get("naics_code") or "").strip()
        sector = sector_for_naics(naics)
        country_is_usa = usa_status(features.get("country"), features.get("state_or_province"))
        state = str(features.get("state_or_province") or "").strip()

        row: dict[str, object] = {
            "A": incident["company_name"],
            "B": sector[1] if sector else _text(features.get("industry")),
            "C": naics or None,
            "D": _text(features.get("registered_address") or features.get("location")),
            "E": state.upper() if len(state) == 2 else (state or None),
            "F": "USA" if country_is_usa else _text(features.get("country")),
            "G": _number(features.get("revenue")),
            "H": _number(features.get("employees")),
            "I": _number(features.get("records_stored_total")),
            "J": _stored_types(features),
            "K": _max_affected(incident_sources),
            "L": normalize_data_types(*(source["data_types_exposed"] for source in incident_sources)),
            "S": ", ".join(regulations[incident_id]) or None,
            "U": ", ".join(other_descriptions[incident_id]) or None,
            "W": incident["incident_date"],
            "X": next((source["attack_type"] for source in incident_sources if source["attack_type"]), None),
            "Y": "\n".join(dict.fromkeys(source["source_url"] for source in incident_sources)) or None,
            "Z": result.status,
            "Incident ID": incident_id,
            "Filter Detail": result.detail,
            "Amounts Not Yet Counted ($)": not_counted.get(incident_id),
            "Why Not Counted": "\n".join(not_counted_reasons[incident_id]) or None,
            "Sources": ", ".join(dict.fromkeys(source["source_name"] for source in incident_sources)),
        }
        for letter in COST_LETTERS:
            row[letter] = costs[incident_id].get(letter)
        rows.append(row)
    # Yes first, then No, then Unknown; inside each, the most complete rows first.
    status_order = {YES: 0, "No": 1, "Unknown": 2}
    letters = [letter for letter, _ in TEMPLATE_COLUMNS if letter not in {"V", "Z"}]
    rows.sort(
        key=lambda row: (
            status_order.get(row["Z"], 3),
            -sum(row.get(letter) not in (None, "") for letter in letters),
            str(row["A"]).casefold(),
        )
    )
    return rows


def not_counted_reason(loss, column: str | None) -> str | None:
    """Why an amount is not added to a cost column (None = it is counted)."""
    currency = (loss["currency"] or "USD").upper()
    if loss["amount"] is None:
        return "no amount"
    if loss["review_status"] not in {"auto_classified", "confirmed"} or column is None:
        return "needs review" + (f": {loss['review_reason']}" if loss["review_reason"] else "")
    if loss["operator"] != "=":
        return f"bound ({loss['operator']}), not an exact amount"
    if currency != "USD":
        return f"in {currency}, not USD"
    if column == "R" and not loss["regulation"]:
        return "fine without regulation"
    return None


def normalize_data_types(*values: object) -> str | None:
    """'SSN, medical records' -> 'PII, PHI'. Order is always PII, PCI, PHI."""
    found = set()
    for value in values:
        if not value:
            continue
        for token in re.split(r"[,;/]| and ", str(value)):
            text = token.strip().casefold()
            if not text:
                continue
            for label, hints in _DATA_TYPE_HINTS:
                if any(hint in text for hint in hints):
                    found.add(label)
                    break
    ordered = [label for label in ("PII", "PCI", "PHI") if label in found]
    return ", ".join(ordered) or None


# --------------------------------------------------------------------- sheets
def _write_rows(worksheet, rows: list[dict[str, object]]) -> None:
    letters = [letter for letter, _ in TEMPLATE_COLUMNS]
    worksheet.append([f"{letter}. {name}" for letter, name in TEMPLATE_COLUMNS] + list(EXTRA_COLUMNS))
    for index, row in enumerate(rows, start=2):
        values = []
        for letter in letters:
            if letter == "V":
                # Same as the Professor's template: computed, blank when nothing is known.
                values.append(f'=IF(COUNT(M{index}:R{index},T{index})=0,"",SUM(M{index}:R{index},T{index}))')
            else:
                values.append(row.get(letter))
        values.extend(row.get(name) for name in EXTRA_COLUMNS)
        worksheet.append(values)
    _style(worksheet, len(TEMPLATE_COLUMNS))
    for letter in MONEY_LETTERS | {"AC"}:
        for cell in worksheet[letter][1:]:
            cell.number_format = "#,##0"
    for letter in COUNT_LETTERS:
        for cell in worksheet[letter][1:]:
            cell.number_format = "#,##0"
    for letter, width in (("Y", 75), ("X", 40), ("D", 40), ("L", 22), ("AB", 40), ("AD", 60)):
        worksheet.column_dimensions[letter].width = width
    for row in worksheet.iter_rows(min_row=2):
        for cell in row:
            cell.alignment = Alignment(wrap_text=cell.column_letter in {"Y", "AD", "X"}, vertical="top")


def _write_cost_mapping(worksheet, taxonomy: Taxonomy) -> None:
    worksheet.append(
        ["Source wording", "Match type", "Template column", "Category", "Subcategory", "Status", "Notes"]
    )
    for row in taxonomy.rows:
        column = (row.get("template_column") or "").strip().upper()
        worksheet.append(
            [
                row.get("source_term"),
                row.get("match_type") or "exact",
                f"{column}. {COLUMN_NAMES[column]}" if column else "(review)",
                row.get("target_category") or None,
                row.get("target_subcategory") or None,
                row.get("mapping_status"),
                row.get("notes") or None,
            ]
        )
    _style(worksheet, 7)


def _write_how_to_read(worksheet, filters: FilterRules) -> None:
    window = (
        f"{filters.incident_date_from or 'any'} to {filters.incident_date_to or 'any'}"
        if (filters.incident_date_from or filters.incident_date_to)
        else "not applied (not confirmed by the Professor yet)"
    )
    lines = [
        ("Sheet", "What it shows"),
        ("Scrape Template", "Only incidents with Z = Yes. This is the deliverable in the Professor's format."),
        ("All Incidents", "Every incident in the database, including Z = No / Unknown. Nothing is deleted."),
        ("Cost Mapping", "How a source's wording (e.g. 'attorney fees') is assigned to a cost column (e.g. N)."),
        ("", ""),
        ("Rule", "Detail"),
        ("Z = Yes", f"Revenue between {filters.revenue_min_usd:,.0f} and {filters.revenue_max_usd:,.0f} USD and a US registered address."),
        ("Z = No", "At least one filter clearly fails; see Filter Detail."),
        ("Z = Unknown", "Nothing fails yet, but an input is missing (usually revenue: Stage C1 not done)."),
        ("Time window", window),
        ("Cost columns M-T", "Sum of classified, exact USD amounts for this incident. One source amount goes to exactly one column."),
        ("Mixed wording", "If one amount covers two columns (e.g. 'legal and forensic costs'), it is not split automatically: it waits in review."),
        ("Fines (R)", "Counted only when the regulation is named in column S."),
        ("V", "Excel formula: sum of M-R and T; blank when no cost is known (never 0 for unknown)."),
        ("Not Yet Counted", "Amounts that need review, are bounds ('up to'), are not in USD, or are fines with no regulation."),
        ("Blank cell", "Unknown. A blank is never the same as 0."),
    ]
    for line in lines:
        worksheet.append(line)
    for cell in (worksheet["A1"], worksheet["B1"], worksheet["A6"], worksheet["B6"]):
        cell.font = Font(bold=True)
    worksheet.column_dimensions["A"].width = 20
    worksheet.column_dimensions["B"].width = 110


def _style(worksheet, template_width: int) -> None:
    worksheet.freeze_panes = "B2"
    worksheet.auto_filter.ref = worksheet.dimensions
    for index, cell in enumerate(worksheet[1], start=1):
        cell.font = Font(bold=True, color="FFFFFF")
        cell.fill = PatternFill("solid", fgColor="1F4E78" if index <= template_width else "7F7F7F")
        cell.alignment = Alignment(wrap_text=True, vertical="top")
        worksheet.column_dimensions[get_column_letter(index)].width = 18
    worksheet.column_dimensions["A"].width = 32


# -------------------------------------------------------------------- helpers
def _add_unique(items: list[str], value: object) -> None:
    if value and value not in items:
        items.append(str(value))


def _text(value: object) -> str | None:
    if value in (None, ""):
        return None
    if isinstance(value, (list, dict)):
        return json.dumps(value, ensure_ascii=False)
    return str(value)


def _number(value: object):
    if value in (None, ""):
        return None
    try:
        number = Decimal(str(value).replace(",", "").replace("$", ""))
    except Exception:
        return None
    return int(number) if number == number.to_integral_value() else number


def _max_affected(incident_sources) -> int | None:
    counts = [source["individuals_affected"] for source in incident_sources if source["individuals_affected"]]
    return max(counts) if counts else None


def _stored_types(features) -> str | None:
    explicit = normalize_data_types(features.get("records_stored_types"))
    if explicit:
        return explicit
    labels = [
        label
        for label, key in (("PII", "pii_records"), ("PCI", "pci_records"), ("PHI", "phi_records"))
        if _number(features.get(key))
    ]
    return ", ".join(labels) or None
