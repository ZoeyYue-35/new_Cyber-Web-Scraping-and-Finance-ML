# Starting point #9: Wikipedia "List of data breaches"

Prof. Arora (Dec 2026): start from sources that already describe incidents in
detail, apply the scraper filters, and only then look for more evidence on the
incidents that pass. This folder is that flow for source #9.

```
Wikipedia list (Stage A)  ->  SEC company facts (C1)  ->  filter (column Z)  ->  A-Z template
 entity, year, records,       revenue for the breach      Yes / No / Unknown     incident_template.xlsx
 org type, method, news link  year, address, industry
```

## Run it

From `web_scraper/` (after `python -m pip install -e .`):

```bash
# Offline: uses the copies saved in this folder on 2026-12-18 (no internet needed)
python -m cyber_loss_pipeline --mode weekly --sources research/wikipedia/sources_wikipedia.toml \
    --db research/wikipedia/output/wikipedia.sqlite --output-dir research/wikipedia/output

# Live: today's Wikipedia page + live SEC data
export SEC_USER_AGENT="Your Name your.email@columbia.edu"
python -m cyber_loss_pipeline --mode weekly
```

Delete `research/wikipedia/output/wikipedia.sqlite` first if you want a clean run.

### Every week, on GitHub (accumulating)

`.github/workflows/weekly-wikipedia.yml` runs the live version every Monday with
`--state`: it stops early if the Wikipedia page has not been edited since last
week, otherwise adds new or changed incidents to `data/weekly/cyber_loss.sqlite`
(never deleting old ones), looks up SEC data only for those, and commits
`data/weekly/` back to this branch. See `data/weekly/README.md`.

## Files

| File | What it is |
|---|---|
| `wikipedia_list_of_data_breaches_rev1391151211.html` | The two Wikipedia tables (Government, Entities) and their references, revision 1391151211, saved 2026-12-18 |
| `sec_cache.json` | SEC data for the 65 companies that matched: ticker list, business address, SIC industry, 10-K revenue, employees |
| `sec_name_aliases.csv` | 27 hand-checked names the exact match misses: renamed companies (Facebook -> Meta, Anthem -> Elevance) and brands (Instagram -> Meta, TJ Maxx -> TJX) |
| `sources_wikipedia.toml` | The offline run's source list |
| `output/incident_template.xlsx` | Result in the Professor's A-Z format (other outputs are regenerated, not committed) |

## Result of the run (2026-12-18)

* **389 incidents** (357 companies) from the Entities table, 2004-2026. Government
  agencies (112 more rows) are off by default: `include_government = true` adds them.
* Wikipedia gives: company (A), records exposed (K, 327 rows), organization type
  -> NAICS sector (B, C), attack method (X), year (W), a news link (Y, 374 rows).
* SEC matched **93 incidents / 72 companies** (all public companies).
* Filter (column Z): **0 Yes, 87 No, 302 Unknown.**
  * Every SEC-matched company is far above $100M revenue (smallest: MongoDB, $267M).
  * The 302 Unknown are private, foreign or non-profit organisations; SEC has no
    revenue for them, so they need another C1 source (OpenCorporates, state
    registries, Form 990, news).
  * 4 Unknown have SEC revenue but only for a year far from the breach (Snapchat
    2013 vs FY2015 $58.7M; Dropbox, Reddit, Roblox). The filter does not decide those.

**Takeaway:** Wikipedia lists the famous breaches, which are almost all large
companies. It is good for incident detail (records, method, news link) but yields
very few $10M-$100M companies.

## Rules worth knowing

* **Year only.** Wikipedia gives a year, not a date; column W keeps just the year.
* **Records.** Only clear counts are kept ("6,400,000", "1.3 million", "Over 10M").
  Sizes (GB), stores, schools and "unknown" stay blank.
* **SEC match.** Exact name after dropping Inc / Corp / Ltd ..., and only if exactly one
  SEC company has that name, plus the alias file. Fuzzy matching was tested and rejected:
  4 of 12 extra matches were wrong (e.g. Pandora radio -> Pandora jewellery).
* **Breach-year revenue.** The 10-K whose fiscal year ends in the breach year, else the
  nearest year. If that year is more than 1 year away, the filter only says "No" when
  the answer cannot plausibly flip (10x over the cap years later); otherwise "Unknown".
* **Companies with several breaches** (AT&T 2008, 2010, 2021, 2024) get the revenue of
  each breach year.
