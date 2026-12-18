# Second pass: free sources for the Wikipedia companies (2026-12-18)

Goal: fill revenue and country for every company on the Wikipedia list, using the
cheapest free source for its type, and stop at the first hit.

| Step | Check | Source |
|---|---|---|
| 1 | Tag type and country | Wikidata entry linked from the Wikipedia row (`wikidata.json`); hand tags in `classify.py` where there is none (marked "please verify") |
| 2 | Not one company / government body | stop, out of scope |
| 3 | Outside the US | stop, fails the US filter |
| 4 | Public, or owned by a public company at breach time | SEC 10-K revenue for the breach year (`../sec_cache.json` + `sec_new.json`), parent revenue for subsidiaries |
| 5 | Nonprofit | IRS Form 990 total revenue, ProPublica Nonprofit Explorer (`propublica.json`) |
| 6 | Still missing | Wikidata revenue statement |
| 7 | Still missing | "Not found in free sources": Columbia library databases (Data Axle, Orbis, PitchBook), then paid (Owler, Crunchbase, D&B, ZoomInfo) |

Run: `python3 classify.py && python3 build_table.py` (from this folder) writes
`company_table.json`; `wikipedia_companies_revenue_lookup.csv` is the same table.

Result: 357 companies; revenue found for 122, 112 outside the US, 23 out of scope,
100 not found in free sources (78 of them US private companies). Meets filters:
0 Yes, 230 No, 104 Unknown. The table is sorted so the Unknown rows come first.

Note: one revenue per company, for its latest breach year.

## VCDB pass (source #5)

`vcdb_hits.json`: the 104 Unknown companies matched by name against the VERIS
Community Database (github.com/vz-risk/VCDB, `data/joined/vcdb.json.zip`).
47 matched; only 3 records carry revenue (Emory Healthcare 2012 $770.5M,
TD Bank 2012 $6.89B, Scribd 2013 $1.1M, which looks low). VCDB's employee-count
band is added to the Sheet as a size hint only; it does not change column Z.

The professor's Guide sheet lists the revenue sources to use: company website,
state business registries, IRS Form 990 (nonprofits), credit / business-data providers.
