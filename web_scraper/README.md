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
Stage A  starting points: one collector per source, each lists incidents
         wikipedia_breaches.py   Wikipedia "List of data breaches" (Professor's #9)
         edpb_news.py            fines in the EDPB news list (#7, European DPAs)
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
for nonprofits that are still `Unknown`. Adding a starting point means writing one Stage A collector; C0, C1,
the filter and the export apply to it unchanged (see `docs/collector_development_guide.md`).
The rules of each step, with their limits, are in `docs/standard_enrichment_flow.md`.

## Run it

From this folder:

```bash
python -m venv .venv && source .venv/bin/activate
python -m pip install -e .
python -m unittest discover -s tests          # 68 tests, no internet needed

# Live: today's sources (SEC asks for a contact in the User-Agent)
export SEC_USER_AGENT="Your Name your.email@columbia.edu"
python -m cyber_loss_pipeline --mode weekly   # -> data/processed/incident_template.xlsx

# Weekly and accumulating, as GitHub runs it: stops early when no source changed
python -m cyber_loss_pipeline --mode weekly --db data/weekly/cyber_loss.sqlite \
    --output-dir data/weekly/output --state data/weekly/state.json   # add --full to redo all

# Offline, from copies saved on 2026-12-18/19 (same result every time)
python -m cyber_loss_pipeline --mode weekly --sources research/wikipedia/sources_wikipedia.toml \
    --db research/wikipedia/output/wikipedia.sqlite --output-dir research/wikipedia/output
python -m cyber_loss_pipeline --mode weekly --sources research/edpb/sources_edpb.toml \
    --db research/edpb/output/edpb.sqlite --output-dir research/edpb/output
```

Re-export after changing `config/filters.toml` or the cost mapping, without scraping:
`python -m cyber_loss_pipeline --mode export`. A source that errors is reported under
`failed`; the others still run and the command exits with code 1.

## Weekly run on GitHub

Every Monday the workflow (1) asks each starting point for its version (Wikipedia
revision id, newest EDPB titles) and stops if nothing changed; (2) otherwise reads
the lists and enriches only new or changed incidents; (3) commits `data/weekly/`
(database, A-Z template, run history in `state.json`) back to the branch. One-time
setup: add the secret `SEC_USER_AGENT`, and allow Actions on the repository.

## Results so far (offline runs)

| Starting point | Incidents | Yes | No | Unknown | Why Unknown |
|---|---|---|---|---|---|
| Wikipedia (rev. 1391151211) | 389 | 1 (Quora, 2018, ~$20M) | 270 | 118 | US private companies with no free revenue figure, or revenue only for a distant year |
| EDPB news (all 130 items) | 98 fines | 0 | 98 | 0 | - |

Details and the filter waterfall: `research/wikipedia/README.md`, `research/edpb/README.md`.

## Files

| Path | What it is |
|---|---|
| `config/sources.toml` | Live sources in run order; the Professor's other sources listed disabled, with the reason |
| `config/filters.toml` | Revenue range and country (the Guide's filters) |
| `config/sec_name_aliases.csv` | Hand-checked name -> SEC CIK: renamed companies, brands, US parents of EU subsidiaries |
| `config/taxonomy_mapping.csv` | Loss wording -> template cost column (M-T) |
| `src/cyber_loss_pipeline/collectors/` | One file per source (see the flow above) |
| `src/cyber_loss_pipeline/pipeline.py` | Runs Stage A, then C0 -> C1 -> C2 -> C3; weekly change check |
| `src/cyber_loss_pipeline/storage.py` | SQLite schema, de-duplication, feature merge (newest dated value wins) |
| `src/cyber_loss_pipeline/filters.py` | Column Z rules, incl. the year-gap rule |
| `src/cyber_loss_pipeline/template_export.py` | The A-Z workbook (Scrape Template, All Incidents, Walkthrough, Cost Mapping) |
| `research/wikipedia/`, `research/edpb/` | Saved copies, caches, hand-checked notes, README with method and results |
| `data/weekly/` | Accumulated weekly results (written by the GitHub Action) |
| `docs/` | `standard_enrichment_flow.md` (rules of each step), `pipeline_reference.md` (other commands, template build, output files, JSONL format), `collector_development_guide.md` (adding a source), `model_integration.md` |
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
