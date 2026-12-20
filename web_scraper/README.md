# Cyber loss web scraper

Builds Prof. Arora's incident-level dataset (the A-Z **Scrape Template** in
`Cyber_Loss_Research_Industries.xlsx`) from public sources, labels every incident
with the scraper filters (column Z), and keeps every number traceable to a link.
It runs by itself every Monday on GitHub (`.github/workflows/weekly-scrape.yml`).

Filters (Guide sheet, the only rules applied): annual revenue $10M-$100M for the
incident year (or the nearest year available), and a registered address in the USA.
There is no time-window rule. Rows are never deleted: a row that fails is labelled
`No` with the reason, and a row with a missing input is `Unknown` with what is missing.

## How the data flows

```
Stage A  starting points: one per source, each lists incidents
         config/sources.d/<source>.toml -> collectors/<source>.py, or a CSV/JSONL another
         scraper wrote (collectors/incident_file.py). Each has research/<source>/README.md.
            |  company, date, records, attack type, fine, link
            v
         SQLite database (storage.py): incidents and their sources; add or update, never delete
            |
Stage C  standard enrichment, the same for every starting point
   C0    wikidata_company.py     type, country, SEC CIK, EIN of each company
   C1    sec_company_facts.py    US public companies: 10-K revenue for the breach year, address, SIC
         propublica_990.py       US nonprofits: Form 990 revenue, address
         research_notes.py       hand-checked findings (JSON Lines, one file per starting point)
            |
         filters.py              column Z: Yes / No / Unknown + reason (config/filters.toml)
         template_export.py      incident_template.xlsx (A-Z), plus CSVs for the model
```

Cheapest first: C0 settles companies registered outside the US before any revenue
is looked up; the SEC step runs for every company (one ticker file, then two calls
per match), so a US parent of an EU subsidiary is still found; Form 990 is tried only
for nonprofits that are still `Unknown`. C0, C1, the filter and the export apply to every
starting point unchanged.
The rules of each step, with their limits, are in `docs/standard_enrichment_flow.md`.

## Starting points

Each starting point owns its files and edits no shared one, so it is added and reviewed
on its own: `config/sources.d/<source>.toml`, `research/<source>/` (method, results and
filter waterfall in its README), its tests, and either a collector
`collectors/<source>.py` or a CSV/JSONL written by an existing scraper.
**How to add one: `docs/adding_a_source.md`.** The ones merged so far are the files in
`config/sources.d/`. The Professor's sources nobody has added yet are disabled
placeholders at the end of `config/sources.toml`.

## Run it

From this folder:

```bash
python -m venv .venv && source .venv/bin/activate
python -m pip install -e .
python -m unittest discover -s tests          # no internet needed

# Live: today's sources (SEC asks for a contact in the User-Agent)
export SEC_USER_AGENT="Your Name your.email@columbia.edu"
python -m cyber_loss_pipeline --mode weekly   # -> data/processed/incident_template.xlsx

# Weekly and accumulating, as GitHub runs it: stops early when no source changed
python -m cyber_loss_pipeline --mode weekly --db ../weekly-data/cyber_loss.sqlite \
    --output-dir ../weekly-data/output --state ../weekly-data/state.json   # add --full to redo all

# One starting point offline, from its saved copies (same result every time)
python -m cyber_loss_pipeline --mode weekly --sources research/<source>/sources_<source>.toml \
    --db research/<source>/output/<source>.sqlite --output-dir research/<source>/output
```

Re-export after changing `config/filters.toml` or the cost mapping, without scraping:
`python -m cyber_loss_pipeline --mode export`. A source that errors is reported under
`failed`; the others still run and the command exits with code 1.

## Weekly run on GitHub

`.github/workflows/weekly-scrape.yml` runs every Monday with the code on `main`:
(1) asks each starting point for its version and stops if nothing changed; (2) otherwise
reads the lists and enriches only new or changed incidents; (3) commits the database, the
A-Z template and the run history to the **`weekly-data` branch**, so `main` holds only
code (`docs/weekly_data_branch.md`). A newly merged starting point is picked up by the
next run without any change to the workflow. One-time setup: the secret `SEC_USER_AGENT`
and write permission for Actions (see the top of the workflow file).

## Files

| Path | What it is |
|---|---|
| `config/sources.toml` | Shared steps (C0, C1) and disabled placeholders for the Professor's other sources; reads `sources.d/` |
| `config/sources.d/` | One file per starting point |
| `config/filters.toml` | Revenue range and country (the Guide's filters) |
| `config/sec_aliases/` | Hand-checked name -> SEC CIK, one file per starting point: renamed companies, brands, US parents of EU subsidiaries |
| `config/taxonomy_mapping.csv` | Loss wording -> template cost column (M-T) |
| `src/cyber_loss_pipeline/collectors/` | One file per source (see the flow above); `incident_file.py` imports any scraper's CSV/JSONL |
| `src/cyber_loss_pipeline/source_config.py` | Reads `sources.toml` + `sources.d/` |
| `src/cyber_loss_pipeline/pipeline.py` | Runs Stage A, then C0 -> C1 -> C2 -> C3; weekly change check |
| `src/cyber_loss_pipeline/storage.py` | SQLite schema, de-duplication, feature merge (newest dated value wins) |
| `src/cyber_loss_pipeline/filters.py` | Column Z rules, incl. the year-gap rule |
| `src/cyber_loss_pipeline/template_export.py` | The A-Z workbook (Scrape Template, All Incidents, Walkthrough, Cost Mapping) |
| `research/<source>/` | One folder per starting point: saved copies, caches, hand-checked notes, README with method and results |
| `docs/` | `adding_a_source.md`, `standard_enrichment_flow.md` (rules of each step), `pipeline_reference.md` (other commands, template build, output files, JSONL format), `collector_development_guide.md` (writing a collector class), `weekly_data_branch.md`, `model_integration.md` |
| `tests/` | Unit and end-to-end tests on saved real data and API-shaped fixtures |

## Rules worth knowing

* **Revenue year.** Revenue is taken for the fiscal year of the incident, else the
  nearest. If it is more than one year away, Z is set only when the answer cannot
  flip (more than 10x the cap); otherwise `Unknown`.
* **Subsidiaries** are judged on the owner's revenue at the time of the breach
  (alias file or hand-checked notes; Wikidata parents are recorded as hints only).
* **Estimates** (traffic-based or employee-band guesses) never set Z on their own.
* **Missing is blank, never zero.** Amounts in another currency are kept but not
  counted in USD columns until a conversion rule is agreed.
* **Access.** Only free, public sources; no CAPTCHA or bot check is bypassed
  (OpenCorporates is not used for that reason).

## Model outputs

Besides the template the export writes `loss_observations.xlsx` (one row per $ amount
with its evidence), `company_features.csv`, `incidents.csv`, `incident_sources.csv`,
`review_queue.csv` and `model_input_wide.csv`. See `docs/model_integration.md`;
the existing model's aggregate CSVs are not overwritten. Ambiguous loss wording goes
to `--mode review-export` / `--mode review-import` instead of being guessed.
