# Weekly results (starting point #9: Wikipedia + SEC)

Written by the GitHub Action `.github/workflows/weekly-wikipedia.yml` every Monday.
Results build up: incidents are added or updated, never deleted, even if a row
later disappears from Wikipedia.

| File | What it is |
|---|---|
| `cyber_loss.sqlite` | The accumulated database: every incident seen so far, its sources, SEC company data, and one `update_history` row per record per run |
| `output/incident_template.xlsx` | The A-Z template, rebuilt from the whole database after each run that found changes |
| `output/*.csv` | The same data as plain tables |
| `state.json` | Last Wikipedia version seen (revision id) and one history line per week: ran / no_change, how many incidents were new or changed |
| `last_run.json` | Full output of the most recent run |

## How a week runs

1. Ask Wikipedia for the page's current revision id (a tiny request).
2. Same id as in `state.json` -> stop. Nothing else is downloaded.
3. Different -> read the list. Rows already in the database with the same
   content count as "unchanged"; new or edited rows are saved.
4. SEC lookups run only for the new or changed incidents.
5. Rebuild the outputs, save the new revision id, commit this folder.

## Run it yourself

From `web_scraper/` (after `python -m pip install -e .`):

```bash
export SEC_USER_AGENT="Your Name your.email@columbia.edu"
python -m cyber_loss_pipeline --mode weekly \
  --db data/weekly/cyber_loss.sqlite --output-dir data/weekly/output \
  --state data/weekly/state.json            # add --full to re-enrich everything
```

## Not in this run

The free-source lookups for private and non-profit companies (Wikidata, IRS
Form 990 via ProPublica, VCDB, manual news checks) are separate scripts in
`research/wikipedia/free_source_lookup/`. So in this folder, column G (revenue)
is filled for SEC companies only, and most private companies stay "Unknown".

The seed (first history line) is the offline run of the page saved on
2026-12-18; the first scheduled run re-checks the live page.
