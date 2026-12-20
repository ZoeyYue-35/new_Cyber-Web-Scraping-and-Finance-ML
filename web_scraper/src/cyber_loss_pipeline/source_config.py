"""Read the source list: ``config/sources.toml`` plus one file per starting point.

``config/sources.toml`` holds what every starting point shares (the enrichment
steps, the disabled placeholders) and a line ``include = "sources.d/*.toml"``.
Each starting point brings its own file in ``config/sources.d/`` with its
``[[sources]]`` blocks (its Stage A collector and, if it has one, its notes
file). Adding a starting point therefore adds a file and edits none, so two
people adding sources at the same time do not touch the same lines.

Rules:

* Included files are read in file-name order, after the main file.
* A block in an included file replaces a block with the same ``key`` in the
  main file (so a placeholder such as ``hhs_ocr`` can stay in the main file
  until someone adds ``sources.d/hhs_ocr.toml``).
* The same ``key`` in two included files is an error.

A file without ``include`` (for example ``research/wikipedia/sources_wikipedia.toml``)
is read on its own, as before.
"""
from __future__ import annotations

import tomllib
from pathlib import Path


def load_sources(path: str | Path) -> list[dict]:
    path = Path(path)
    main = tomllib.loads(path.read_text(encoding="utf-8"))
    sources: list[dict] = [dict(block) for block in main.get("sources", [])]
    patterns = main.get("include") or []
    if isinstance(patterns, str):
        patterns = [patterns]

    position = {block.get("key"): index for index, block in enumerate(sources)}
    from_include: dict[str, Path] = {}
    for pattern in patterns:
        for extra in sorted(path.parent.glob(pattern)):
            for block in tomllib.loads(extra.read_text(encoding="utf-8")).get("sources", []):
                block = dict(block)
                key = block.get("key")
                if not key:
                    raise ValueError(f"{extra}: every [[sources]] block needs a key")
                if key in from_include:
                    raise ValueError(
                        f"Source key {key!r} is defined in both {from_include[key].name} and {extra.name}"
                    )
                from_include[key] = extra
                if key in position:
                    sources[position[key]] = block
                else:
                    position[key] = len(sources)
                    sources.append(block)
    return sources
