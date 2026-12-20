# Starting point #9: Wikipedia "List of data breaches"

Prof. Arora (Dec 2026): start from sources that already describe incidents in
detail, apply the scraper filters, and only then look for more evidence on the
incidents that pass. This folder is that flow for source #9.

```
Wikipedia list (Stage A) -> C0 Wikidata tags -> C1 SEC / Form 990 / hand-checked notes -> filter (Z) -> A-Z template
 entity, year, records,     type, country,      revenue for the breach year, address    Yes / No / Unknown
 org type, method, link,    CIK, EIN
 the company's article
```

The enrichment steps are the shared ones (`docs/standard_enrichment_flow.md`); this
folder only holds the saved copies and the hand-checked notes for this starting point.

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

The weekly GitHub run (`.github/workflows/weekly-scrape.yml`) runs the live version of
the same chain with `config/sources.toml` + `config/sources.d/wikipedia.toml` and accumulates the results on the `weekly-data` branch.

## Files

| File | What it is |
|---|---|
| `wikipedia_list_of_data_breaches_rev1391151211.html` | The two Wikipedia tables (Government, Entities) and their references, revision 1391151211, saved 2026-12-18 |
| `wikidata_cache.json` | C0: Wikidata items of the 285 company articles linked from the list (type, country, CIK, EIN, owners), saved 2026-12-18 |
| `sec_cache.json` | C1: SEC ticker list, submissions and company facts for the matched companies |
| `propublica_cache.json` | C1: Form 990 search results and filings (ProPublica) for the nonprofits |
| `c1_firmographics.jsonl` | C1: 234 hand-checked findings: revenue from news, Form 990s matched by hand, parent companies, country tags for companies with no Wikidata item, and the Quora fact sheet |
| `sources_wikipedia.toml` | The offline run's source list (the same chain as `config/sources.toml`, on the saved copies) |
| `output/incident_template.xlsx` | Result in the Professor's A-Z format (other outputs are regenerated, not committed) |

The SEC name aliases for these companies are in `config/sec_aliases/wikipedia.csv`.

## Result (offline run on the saved copies)

**Filter waterfall, by company (357 companies, 389 incidents):**

| Step | Left | Excluded | What was excluded |
|---|---|---|---|
| Rows on the page | 501 rows | | |
| Government agencies (out of scope by design) | 389 incidents / 357 companies | 112 rows | the Government table |
| Registered outside the US | 236 | 121 | Air India, Deloitte, EasyJet, Honda Canada ... (Wikidata C0 or hand tag) |
| Revenue above $100M | 114 | 122 | almost all public companies (SEC 10-K), plus large nonprofits (Form 990) |
| Revenue below $10M | 113 | 1 | Scribd |
| **Passes both filters** | **1** | | **Quora: 2018 breach, revenue about $20M (Recode via Axios), Mountain View, CA** |
| Still Unknown | 112 | | 95 US private companies with no free revenue figure; 5 with revenue only for a distant year (Reddit, Dropbox, Snapchat, Roblox, Elance); 12 that are not one company (Pandora Papers, Collection No. 1 ...) |

By incident: 1 Yes, 273 No, 115 Unknown. Wikipedia gives company (A), records exposed
(K, 327 rows), organization type -> NAICS sector (B, C), attack method (X), year (W)
and a news link (Y, 374 rows).

**Takeaway:** Wikipedia lists the famous breaches, which are almost all large
companies. It is good for incident detail (records, method, news link) but yields
very few $10M-$100M companies.

## Rules worth knowing

* **Year only.** Wikipedia gives a year, not a date; column W keeps just the year.
* **Records.** Only clear counts are kept ("6,400,000", "1.3 million", "Over 10M").
  Sizes (GB), stores, schools and "unknown" stay blank.
* **SEC match.** Exact name after dropping Inc / Corp / Ltd ..., and only if exactly one
  SEC company has that name; then the alias file; then the CIK on the Wikidata item of
  the company's own article. Fuzzy matching was tested and rejected: 4 of 12 extra
  matches were wrong (e.g. Pandora radio -> Pandora jewellery).
* **Hand-checked notes.** Quora's revenue (a round figure: its $2B valuation was
  reported as 100x 2018 revenue) and address (Comparably, current listing) are not
  from the Professor's 10 sources; the Guide allows company websites and news. Myspace
  is judged on its owner Time Inc. (FY2016 revenue $3.08B). Mozilla stays Unknown: the
  Form 990 covers the Foundation, not the Mozilla Corporation that ran the breached site.
* **Breach-year revenue.** The 10-K whose fiscal year ends in the breach year, else the
  nearest year. If that year is more than 1 year away, the filter only says "No" when
  the answer cannot plausibly flip (10x over the cap years later); otherwise "Unknown".
* **Companies with several breaches** (AT&T 2008, 2010, 2021, 2024) get the revenue of
  each breach year.
