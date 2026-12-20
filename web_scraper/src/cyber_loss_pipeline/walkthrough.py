"""The "Walkthrough" sheet: how one incident travels through the pipeline.

Part 1 explains the stages in one table. Part 2 traces real example incidents
from the database, step by step, with the value produced at each step and the
source it came from. Examples are picked automatically:
the first incident with Z = Yes, the first with a counted cost, and the first
"Unknown" incident that has company research (to show why it stays Unknown).
"""
from __future__ import annotations

import json
import sqlite3
from decimal import Decimal

from openpyxl.styles import Alignment, Font, PatternFill

from .filters import FilterRules
from .taxonomy import Taxonomy

STAGES = (
    ("1", "A. Incident list",
     "A collector reads one starting point (one per source, e.g. a breach list or a regulator's fines) and "
     "turns each row into a record: company, date, records, source link. Nothing is filtered yet.",
     "collectors/<source>.py or collectors/incident_file.py; config/sources.d/<source>.toml",
     "All Incidents: columns A, W, Y"),
    ("2", "B. Store and de-duplicate",
     "Each record is saved in the SQLite database. The same company with the same breach date from the "
     "same source becomes one incident; rows are added or updated, never deleted.",
     "storage.py",
     "All Incidents: Incident ID"),
    ("3", "C0 + C1. Company facts",
     "C0 tags every company (type, country, CIK, EIN) from Wikidata; C1 adds revenue, address and NAICS "
     "from SEC 10-Ks, IRS Form 990s and hand-checked notes. Facts are merged; each keeps its link.",
     "collectors/wikidata_company.py, sec_company_facts.py, propublica_990.py, research_notes.py",
     "Columns B-L and X; source links in Y"),
    ("4", "Filter (label, never delete)",
     "Revenue $10M-$100M and a US address -> Yes. A clear failure -> No. Missing input -> Unknown. "
     "Changing the rule only needs a re-export, not a new scrape.",
     "config/filters.toml; filters.py",
     "Column Z and Filter Detail"),
    ("5", "C2. Loss amounts",
     "Only for companies not marked No. Each $ amount is stored once, with the source's own wording, "
     "the evidence sentence and where it was found.",
     "amounts a starting point reports (e.g. fines); collectors/research_notes.py (hand-checked); later scrapers",
     "loss_observations.xlsx"),
    ("6", "Cost mapping",
     "The wording decides the column, e.g. 'class action settlement' -> N (Legal), 'forensic investigation' "
     "-> O. Wording that spans two columns or is ambiguous goes to human review instead of being guessed.",
     "config/taxonomy_mapping.csv; taxonomy.py",
     "Cost Mapping sheet; columns M-U"),
    ("7", "Export",
     "Amounts are summed per incident and column; V is an Excel formula over M-R and T. Rows with Z = Yes "
     "go to Scrape Template; every row stays in All Incidents.",
     "template_export.py",
     "Scrape Template; All Incidents"),
)

HEADER_FILL = PatternFill("solid", fgColor="1F4E78")
STEP_FILL = PatternFill("solid", fgColor="DDEBF7")


def write_walkthrough(worksheet, connection: sqlite3.Connection, rows, taxonomy: Taxonomy,
                      filters: FilterRules) -> None:
    from .template_export import not_counted_reason  # avoid an import cycle

    connection.row_factory = sqlite3.Row
    worksheet.append(["Full-pipeline walkthrough: how one incident becomes one row of the Scrape Template"])
    worksheet["A1"].font = Font(bold=True, size=14)
    worksheet.append([])
    worksheet.append(["Part 1. The data flow"])
    worksheet[worksheet.max_row][0].font = Font(bold=True, size=12)
    _header(worksheet, ["Step", "Stage", "What happens", "Code / config", "Where you see it"])
    for stage in STAGES:
        worksheet.append(list(stage))

    examples = _pick_examples(rows)
    worksheet.append([])
    worksheet.append(["Part 2. Real examples, traced step by step"])
    worksheet[worksheet.max_row][0].font = Font(bold=True, size=12)
    if not examples:
        worksheet.append(["", "No incidents in the database yet."])
    for number, (label, row) in enumerate(examples, start=1):
        worksheet.append([])
        worksheet.append([f"Example {number}: {row['A']}  ({label})"])
        worksheet[worksheet.max_row][0].font = Font(bold=True, color="1F4E78", size=12)
        _header(worksheet, ["Step", "Stage", "What the pipeline did", "Value", "Source"])
        for line in _trace(connection, row, taxonomy, not_counted_reason):
            worksheet.append(list(line))
            if line[0]:
                for cell in worksheet[worksheet.max_row][:2]:
                    cell.fill = STEP_FILL

    for column, width in zip("ABCDE", (7, 26, 70, 55, 60)):
        worksheet.column_dimensions[column].width = width
    for sheet_row in worksheet.iter_rows(min_row=1):
        # Titles sit alone in column A and must not wrap inside the narrow column.
        is_title = sheet_row[0].value and all(cell.value in (None, "") for cell in sheet_row[1:])
        for cell in sheet_row:
            cell.alignment = Alignment(wrap_text=not is_title, vertical="top")
    worksheet.freeze_panes = "A2"


def _pick_examples(rows):
    picked, seen = [], set()

    def add(label, predicate):
        for row in rows:
            if row["Incident ID"] not in seen and predicate(row):
                picked.append((label, row))
                seen.add(row["Incident ID"])
                return

    add("passes the filters: Z = Yes", lambda row: row["Z"] == "Yes")
    add("has a published cost", lambda row: any(row.get(letter) for letter in "MNOPQRT"))
    add("stays Unknown after research", lambda row: row["Z"] == "Unknown" and len(str(row["Sources"]).split(",")) > 1)
    return picked


def _trace(connection, row, taxonomy, not_counted_reason):
    incident_id = row["Incident ID"]
    incident = connection.execute(
        "SELECT company_key, incident_date FROM incidents WHERE incident_id = ?", (incident_id,)
    ).fetchone()
    sources = connection.execute(
        """
        SELECT source_id, source_name, source_url, individuals_affected, attack_type,
               data_types_exposed, raw_json
        FROM incident_sources WHERE incident_id = ?
        ORDER BY first_observed_at, source_name
        """,
        (incident_id,),
    ).fetchall()
    stage_a_names = _stage_a_names(connection)
    stage_a = [source for source in sources if source["source_name"] in stage_a_names]
    stage_a_ids = {source["source_id"] for source in stage_a}
    lines = []

    # Step 1: Stage A
    for index, source in enumerate(stage_a):
        raw = _inner_raw(source["raw_json"])
        shown = ", ".join(f"{key} = {value or '(blank)'}" for key, value in raw.items()
                          if key not in {"landing_url", "data_url"})
        lines.append(("1" if index == 0 else "", "A. Incident list" if index == 0 else "",
                      f"Raw row from {source['source_name']} (no revenue, no $)", shown, source["source_url"]))

    # Step 2: Stage B
    lines.append(("2", "B. Store and de-duplicate",
                  f"{len(stage_a)} notice(s) -> 1 incident; later steps attach "
                  f"{len(sources) - len(stage_a)} more source record(s) to it",
                  f"Incident ID {incident_id}; incident date {incident['incident_date'] or '(unknown)'}", ""))

    # Step 3: C1 company facts and notice details
    first = True
    for feature in connection.execute(
        "SELECT features_json, source_url, as_of_date FROM company_features WHERE company_key = ? "
        "ORDER BY as_of_date DESC, retrieved_at DESC",
        (incident["company_key"],),
    ):
        values = json.loads(feature["features_json"] or "{}")
        shown = "; ".join(f"{key} = {value}" for key, value in values.items() if key != "as_of_date")
        lines.append(("3" if first else "", "C1. Company facts" if first else "",
                      "Company facts found", shown, feature["source_url"]))
        first = False
    for source in sources:
        details = [
            f"people affected = {source['individuals_affected']:,}" if source["individuals_affected"] else "",
            f"data types = {source['data_types_exposed']}" if source["data_types_exposed"] else "",
            f"attack type = {source['attack_type']}" if source["attack_type"] else "",
        ]
        details = "; ".join(item for item in details if item)
        note = _inner_raw(source["raw_json"]).get("notes")
        if details or (note and source["source_id"] not in stage_a_ids):
            lines.append(("3" if first else "", "C1. Company facts" if first else "",
                          "Notice details" if details else "Reviewer note",
                          "; ".join(item for item in (details, f"Note: {note}" if note else "") if item),
                          source["source_url"]))
            first = False
    if first:
        lines.append(("3", "C1. Company facts", "Not researched yet",
                      "Revenue, address and NAICS still blank", ""))

    # Step 4: filter
    lines.append(("4", "Filter", "Revenue $10M-$100M and US address?",
                  f"Z = {row['Z']}  ({row['Filter Detail']})", "config/filters.toml"))

    # Step 5 + 6: losses and mapping
    losses = connection.execute(
        """
        SELECT l.*, s.source_url,
               (SELECT MIN(q.reason) FROM review_queue q
                WHERE q.observation_id = l.observation_id AND q.status = 'open') AS review_reason
        FROM loss_observations l JOIN incident_sources s USING (source_id)
        WHERE l.incident_id = ?
        ORDER BY l.observation_date
        """,
        (incident_id,),
    ).fetchall()
    if not losses:
        lines.append(("5", "C2. Loss amounts", "No amount recorded for this incident (none published or not researched yet)",
                      "M-T stay blank (blank = unknown, never 0)", ""))
        lines.append(("6", "Cost mapping", "Nothing to map", "", "config/taxonomy_mapping.csv"))
    for index, loss in enumerate(losses):
        column = taxonomy.template_column(loss["category"], loss["subcategory"])
        reason = not_counted_reason(loss, column)
        amount = f"${Decimal(loss['amount']):,.0f}" if loss["amount"] is not None else "(no amount)"
        lines.append(("5" if index == 0 else "", "C2. Loss amounts" if index == 0 else "",
                      f"Amount found: {amount}, source wording '{loss['reported_term']}'",
                      loss["evidence_text"] or "", loss["source_url"]))
        lines.append(("6" if index == 0 else "", "Cost mapping" if index == 0 else "",
                      f"'{loss['reported_term']}' -> {loss['category'] or 'unmapped'}"
                      + (f" / {loss['subcategory']}" if loss["subcategory"] else ""),
                      f"Column {column}: counted" if reason is None else f"Not counted: {reason}",
                      "config/taxonomy_mapping.csv"))

    # Step 7: result
    costs = {letter: row.get(letter) for letter in "MNOPQRT" if row.get(letter)}
    total = sum((Decimal(value) for value in costs.values()), Decimal(0)) if costs else None
    summary = "; ".join(
        part for part in (
            f"G revenue = {row['G']:,}" if row.get("G") else "G revenue = (blank)",
            f"K people = {row['K']:,}" if row.get("K") else "",
            f"L = {row['L']}" if row.get("L") else "",
            "; ".join(f"{letter} = {value:,.0f}" for letter, value in costs.items()),
            f"V total = {total:,.0f}" if total is not None else "V total = (blank)",
            f"X = {row['X']}" if row.get("X") else "",
            f"Z = {row['Z']}",
        ) if part
    )
    sheet = "Scrape Template and All Incidents" if row["Z"] == "Yes" else "All Incidents only"
    lines.append(("7", "Export", f"Final row (in {sheet})", summary, ""))
    return lines


def _stage_a_names(connection) -> set[str]:
    # Stage A records are the ones that created the incident; Stage C records
    # carry incident_id in their raw payload.
    names = set()
    for source in connection.execute("SELECT DISTINCT source_name, raw_json FROM incident_sources"):
        if not json.loads(source["raw_json"] or "{}").get("incident_id"):
            names.add(source["source_name"])
    return names


def _inner_raw(raw_json) -> dict:
    raw = json.loads(raw_json or "{}")
    inner = raw.get("raw")
    return inner if isinstance(inner, dict) else raw


def _header(worksheet, values) -> None:
    worksheet.append(values)
    for cell in worksheet[worksheet.max_row]:
        cell.font = Font(bold=True, color="FFFFFF")
        cell.fill = HEADER_FILL
