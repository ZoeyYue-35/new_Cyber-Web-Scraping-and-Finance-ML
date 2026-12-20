# Weekly results (branch `weekly-data`)

This branch holds only data. It is written by the GitHub Action
`.github/workflows/weekly-scrape.yml` every Monday, using the code on `main`: every
starting point in `web_scraper/config/sources.d/`, then the standard enrichment flow
(Wikidata tags, SEC 10-K, Form 990, hand-checked notes), the filter and the A-Z export.
Results build up: incidents are added or updated, never deleted, even if a row later
disappears from its source. Code changes go to `main`, never to this branch.

| File | What it is |
|---|---|
| `output/incident_template.xlsx` | The A-Z template, rebuilt from the whole database after each run that found changes |
| `output/*.csv` | The same data as plain tables (incidents, sources, company features, loss observations, model input) |
| `cyber_loss.sqlite` | The accumulated database: every incident seen so far, its sources, company facts, and one `update_history` row per record per run |
| `state.json` | Last version seen of each starting point and one history line per week: ran / no_change, how many incidents were new or changed, which sources failed |
| `last_run.json` | Full output of the most recent run |

Each commit message names the `main` commit whose code produced it.

## How a week runs

1. Ask each starting point for its version. All the same as in `state.json` -> stop.
   A starting point merged since last week has no saved version, so the run goes ahead.
2. Otherwise read the lists. Rows already stored with the same content are "unchanged";
   new or edited rows are saved.
3. Enrichment (C0, C1) runs only for the new or changed incidents. After an enrichment
   step itself changes, run the Action by hand with "full" ticked to redo every incident.
4. Rebuild the outputs, save the versions, commit to this branch.

## Get the results

* Browse: switch the branch selector on GitHub to `weekly-data` and open `output/`.
* Locally: `git fetch origin weekly-data && git worktree add ../weekly-data origin/weekly-data`.

## Run the same thing yourself

From `web_scraper/` on `main` (after `python -m pip install -e .`):

```bash
export SEC_USER_AGENT="Your Name your.email@columbia.edu"
python -m cyber_loss_pipeline --mode weekly --db ../weekly-data/cyber_loss.sqlite \
  --output-dir ../weekly-data/output --state ../weekly-data/state.json   # add --full to redo everything
```
