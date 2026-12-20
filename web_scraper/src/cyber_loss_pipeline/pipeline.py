from __future__ import annotations

import json
import os
import tomllib
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from .collectors import (
    ENRICHMENT_STEPS,
    STAGE_ENRICHMENT,
    STAGE_INCIDENT_LIST,
    JsonlCollector,
    RunContext,
    SkipSource,
    get_collector_class,
)
from .export import export_all
from .filters import FilterRules
from .storage import Store
from .taxonomy import Taxonomy


def run_jsonl(
    input_path: str | Path,
    database_path: str | Path,
    taxonomy_path: str | Path,
) -> dict[str, int]:
    taxonomy = Taxonomy.from_csv(taxonomy_path)
    counts: Counter[str] = Counter()
    with Store(database_path) as store:
        for record in JsonlCollector(input_path).collect():
            counts[store.upsert(record, taxonomy)] += 1
    return {status: counts.get(status, 0) for status in ("new", "updated", "unchanged")}


def run_live(
    sources_path: str | Path,
    database_path: str | Path,
    taxonomy_path: str | Path,
    environment: dict[str, str] | None = None,
    filters_path: str | Path | None = None,
    incremental: bool = False,
) -> dict[str, object]:
    """Run enabled sources: Stage A (incident lists) first, then Stage C (enrichment).

    Stage C runs in steps C1 -> C2 -> C3. Before each step the company list is
    re-read from SQLite with a filter label (Yes / No / Unknown), so C2 and C3
    see the revenue and address that C1 just found.

    A source that fails is recorded under ``failed`` and the remaining sources
    still run. A source that is enabled but not configured is recorded under
    ``skipped``. An enabled source naming an unknown collector is a
    configuration error and stops the run before anything is collected.

    ``incremental=True`` (weekly runs): Stage C only looks up incidents that
    Stage A found new or changed in this run. Incidents already enriched in an
    earlier run keep their stored values, so the work grows with what changed,
    not with the size of the list. Nothing is ever deleted from the database.
    """
    sources_config = tomllib.loads(Path(sources_path).read_text(encoding="utf-8"))
    taxonomy = Taxonomy.from_csv(taxonomy_path)
    filters = FilterRules.from_toml(filters_path)
    context = RunContext(environment=dict(os.environ if environment is None else environment))

    enabled = [source for source in sources_config.get("sources", []) if source.get("enabled", False)]
    planned = []
    for source in enabled:
        collector_name = source.get("collector")
        if not collector_name:
            raise ValueError(f"Enabled source {source.get('key')!r} has no collector")
        planned.append((source, get_collector_class(collector_name)))

    source_counts: dict[str, dict[str, int]] = {}
    skipped: dict[str, str] = {}
    failed: dict[str, str] = {}
    changed_incidents: set[str] = set()

    with Store(database_path) as store:
        steps = [(STAGE_INCIDENT_LIST, None)] + [
            (STAGE_ENRICHMENT, step) for step in ENRICHMENT_STEPS
        ]
        for stage, step in steps:
            if stage == STAGE_ENRICHMENT:
                companies = store.list_incident_companies(filters)
                if incremental:
                    companies = _only_changed(companies, changed_incidents)
                context.incident_companies = companies
            for source, collector_class in planned:
                if collector_class.stage != stage:
                    continue
                if step is not None and collector_class.enrichment_step != step:
                    continue
                key = source["key"]
                try:
                    collector = collector_class.from_config(source, context)
                except SkipSource as exc:
                    skipped[key] = str(exc)
                    continue

                counts: Counter[str] = Counter()
                try:
                    for record in collector.collect():
                        status = store.upsert(record, taxonomy)
                        counts[status] += 1
                        if stage == STAGE_INCIDENT_LIST and status != "unchanged":
                            changed_incidents.add(store.last_incident_id)
                except Exception as exc:  # keep other sources running
                    failed[key] = f"{type(exc).__name__}: {exc}"
                source_result = {
                    status: counts.get(status, 0)
                    for status in ("new", "updated", "unchanged")
                }
                if hasattr(collector, "skipped_rows"):
                    source_result["skipped_rows"] = collector.skipped_rows
                if getattr(collector, "skipped_reasons", None):
                    source_result["skipped_reasons"] = list(collector.skipped_reasons)
                source_counts[key] = source_result

    result: dict[str, object] = {"sources": source_counts, "skipped": skipped, "failed": failed}
    if incremental:
        result["changed_incidents"] = len(changed_incidents)
    return result


def _only_changed(companies: list[dict], changed: set[str]) -> list[dict]:
    """Keep only the incidents in ``changed``; drop companies left with none."""
    kept = []
    for company in companies:
        incidents = [i for i in company.get("incidents", []) if i.get("incident_id") in changed]
        if incidents:
            kept.append({**company, "incidents": incidents})
    return kept


def run_weekly(
    sources_path: str | Path,
    database_path: str | Path,
    taxonomy_path: str | Path,
    output_dir: str | Path,
    environment: dict[str, str] | None = None,
    filters_path: str | Path | None = None,
    state_path: str | Path | None = None,
    full: bool = False,
) -> dict[str, object]:
    """Collect, then always export, even if some sources failed.

    With ``state_path`` (the scheduled weekly run), the run is incremental:

    1. Ask each enabled Stage A source for its current version (for Wikipedia,
       the page's revision id). If every version equals the one saved last
       week and the database exists, stop: ``status = "no_change"``.
    2. Otherwise collect. Stage A re-reads the list; the database keeps every
       incident ever seen (rows are added or updated, never deleted). Stage C
       only looks up the incidents that are new or changed.
    3. Save the new versions and a line of run history in the state file.

    ``full=True`` ignores the saved versions and enriches every incident.
    """
    if state_path is None:
        collection = run_live(sources_path, database_path, taxonomy_path, environment, filters_path)
        exported = export_all(database_path, output_dir, taxonomy_path, filters_path)
        return {**collection, "exported": [str(path) for path in exported]}

    state_file = Path(state_path)
    state = json.loads(state_file.read_text(encoding="utf-8")) if state_file.exists() else {}
    versions = probe_versions(sources_path)
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    unchanged = (
        not full
        and Path(database_path).exists()
        and bool(versions)
        and all(value is not None for value in versions.values())
        and versions == state.get("versions")
    )
    if unchanged:
        _save_state(state_file, state, versions, now, "no_change", None)
        return {"status": "no_change", "versions": versions}

    collection = run_live(
        sources_path, database_path, taxonomy_path, environment, filters_path,
        incremental=not full,
    )
    exported = export_all(database_path, output_dir, taxonomy_path, filters_path)
    stage_a_failed = any(key in collection["failed"] for key in versions)
    # Keep last week's versions if Stage A failed, so next week tries again.
    saved_versions = state.get("versions", {}) if stage_a_failed else versions
    _save_state(state_file, state, saved_versions, now, "ran", collection)
    return {
        "status": "ran",
        "versions": versions,
        **collection,
        "exported": [str(path) for path in exported],
    }


def probe_versions(sources_path: str | Path) -> dict[str, str | None]:
    """Current version of each enabled Stage A source (None if it cannot tell)."""
    sources_config = tomllib.loads(Path(sources_path).read_text(encoding="utf-8"))
    versions: dict[str, str | None] = {}
    for source in sources_config.get("sources", []):
        if not source.get("enabled", False) or not source.get("collector"):
            continue
        collector_class = get_collector_class(source["collector"])
        if collector_class.stage != STAGE_INCIDENT_LIST:
            continue
        try:
            versions[source["key"]] = collector_class.probe_version(source)
        except Exception:  # a failed probe means "run anyway"
            versions[source["key"]] = None
    return versions


def _save_state(state_file: Path, state: dict, versions: dict, now: str, status: str,
                collection: dict | None) -> None:
    entry: dict[str, object] = {"run_at": now, "status": status}
    if collection is not None:
        entry["changed_incidents"] = collection.get("changed_incidents")
        entry["sources"] = collection.get("sources")
        if collection.get("failed"):
            entry["failed"] = collection["failed"]
    history = (state.get("history") or [])[-103:] + [entry]  # about two years of weekly runs
    state_file.parent.mkdir(parents=True, exist_ok=True)
    state_file.write_text(
        json.dumps({"versions": versions, "last_run_at": now, "history": history}, indent=2, sort_keys=True)
        + "\n",
        encoding="utf-8",
    )
