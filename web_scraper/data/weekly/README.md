# Weekly results (all starting points)

Written by the GitHub Action `.github/workflows/weekly-scrape.yml` every Monday, with
`config/sources.toml`: Wikipedia list of data breaches and EDPB fines, then the
standard enrichment flow (Wikidata tags, SEC 10-K, Form 990, hand-checked notes),
the filter and the A-Z export. Results build up: incidents are added or updated,
never deleted, even if a row later disappears from its source.

| File | What it is |
|---|---|
| `cyber_loss.sqlite` | The accumulated database: every incident seen so far, its sources, company facts, and one `update_history` row per record per run |
| `output/incident_template.xlsx` | The A-Z template, rebuilt from the whole database after each run that found changes |
| `output/*.csv` | The same data as plain tables (incidents, sources, company features, loss observations, model input) |
| `state.json` | Last version seen of each starting point and one history line per week: ran / no_change, how many incidents were new or changed |
| `last_run.json` | Full output of the most recent run (written by the Action) |

## How a week runs

1. Ask each starting point for its version: Wikipedia revision id, hash of the newest
   EDPB titles. All the same as in `state.json` -> stop.
2. Otherwise read the lists. Rows already stored with the same content are "unchanged";
   new or edited rows are saved.
3. Enrichment (C0, C1) runs only for the new or changed incidents.
4. Rebuild the outputs, save the versions, commit this folder.

## Run it yourself

From `web_scraper/` (after `python -m pip install -e .`):

```bash
export SEC_USER_AGENT="Your Name your.email@columbia.edu"
python -m cyber_loss_pipeline --mode weekly --db data/weekly/cyber_loss.sqlite \
  --output-dir data/weekly/output --state data/weekly/state.json   # add --full to redo everything
```

The seed (first history lines) is the offline run of the copies saved on 2026-12-18/19
(`research/wikipedia`, `research/edpb`); the first scheduled run re-reads the live pages.
