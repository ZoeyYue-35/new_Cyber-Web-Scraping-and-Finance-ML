from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field
from typing import Any, Callable

from ..models import SourceRecord

# Stage A collectors find incidents (who was breached, when, how many records).
STAGE_INCIDENT_LIST = "incident_list"
# Stage C collectors enrich companies that are already on the incident list
# (firmographics, loss amounts, security controls).
STAGE_ENRICHMENT = "enrichment"
STAGES = (STAGE_INCIDENT_LIST, STAGE_ENRICHMENT)

# Order inside Stage C (see docs/standard_enrichment_flow.md):
# C0 tags each company (type, country, CIK, EIN) so that companies outside the
#    US fail the filter before any revenue lookup, and C1 knows where to look.
# C1 (firmographics: revenue, address, NAICS) comes next, because the
#    Professor's filters (revenue $10M-$100M, USA) need those fields.
# C2 (loss amounts) and C3 (security controls) then see each company's
#    filter_status and can skip the ones that fail.
ENRICHMENT_STEPS = ("C0", "C1", "C2", "C3")


class SkipSource(Exception):
    """Raised by ``from_config`` when a source is enabled but not runnable yet.

    Use this for missing configuration (for example, no SEC CIKs). The pipeline
    reports the reason under ``skipped`` instead of failing the whole run.
    """


@dataclass
class RunContext:
    """Information the pipeline gives collectors when it builds them.

    ``incident_companies`` is filled after Stage A finishes, so Stage C
    (enrichment) collectors can look up only companies that had an incident.
    """

    environment: Mapping[str, str] = field(default_factory=dict)
    incident_companies: list[dict[str, Any]] = field(default_factory=list)

    def companies_to_enrich(self) -> list[dict[str, Any]]:
        """Incident companies minus those that clearly fail the filters.

        ``filter_status`` is Yes / No / Unknown (see filters.py). Unknown stays
        in, because a missing revenue is not a reason to drop a company.
        """
        return [
            company
            for company in self.incident_companies
            if company.get("filter_status") != "No"
        ]


class Collector(ABC):
    #: Which stage this collector belongs to. Override in subclasses.
    stage: str = STAGE_INCIDENT_LIST
    #: For Stage C collectors only: "C1" (firmographics), "C2" (losses) or "C3" (controls).
    enrichment_step: str = "C2"

    @classmethod
    def from_config(cls, source: Mapping[str, Any], context: RunContext) -> "Collector":
        """Build the collector from its ``[[sources]]`` block in sources.toml."""
        raise NotImplementedError(f"{cls.__name__} does not implement from_config")

    @classmethod
    def probe_version(cls, source: Mapping[str, Any]) -> str | None:
        """Cheap check of the source's current version, used by weekly runs.

        Return a string that changes whenever the source has new content (a page
        revision id, a file hash, a last-modified date), or None when the source
        cannot tell. The weekly run skips all work when every enabled Stage A
        source returns the same version as last time.
        """
        return None

    @abstractmethod
    def collect(self) -> Iterator[SourceRecord]:
        """Yield source records without writing to storage."""
        raise NotImplementedError


_REGISTRY: dict[str, type[Collector]] = {}


def register(name: str) -> Callable[[type[Collector]], type[Collector]]:
    """Class decorator: make a collector available as ``collector = "<name>"``."""

    def decorator(cls: type[Collector]) -> type[Collector]:
        if cls.stage not in STAGES:
            raise ValueError(f"{cls.__name__}.stage must be one of {STAGES}")
        if cls.stage == STAGE_ENRICHMENT and cls.enrichment_step not in ENRICHMENT_STEPS:
            raise ValueError(f"{cls.__name__}.enrichment_step must be one of {ENRICHMENT_STEPS}")
        if name in _REGISTRY and _REGISTRY[name] is not cls:
            raise ValueError(f"Collector name {name!r} is already registered")
        _REGISTRY[name] = cls
        return cls

    return decorator


def get_collector_class(name: str) -> type[Collector]:
    try:
        return _REGISTRY[name]
    except KeyError as exc:
        raise ValueError(f"No collector is registered as {name!r}") from exc


def registered_collectors() -> dict[str, type[Collector]]:
    return dict(_REGISTRY)
