# Standard enrichment flow (any starting point -> A-Z template)

A starting point (Stage A collector) only has to give, per incident: company name,
incident date, and what it already knows (records, attack type, fine, source link;
optionally the company's own Wikipedia article). Every company then goes through
the same steps, cheapest first. The steps are pipeline collectors, so they run in
the weekly GitHub job for every starting point without any change.

| Step | Collector | Fills / which companies | Source | Rule | Limits |
|---|---|---|---|---|---|
| A | one per starting point | A, W, K, L, X, Y (R, S for fines) | the starting point | parse the list; never filter here | Wikipedia gives the year only; EDPB titles give the decision date, not the breach date |
| C0 | `wikidata_company` | type (public / private / nonprofit / government), F country, SEC CIK, EIN / every company with a linked article | `en.wikipedia.org/w/api.php` (article -> item, redirects followed), `www.wikidata.org/w/api.php` | only the item behind the company's own article; event pages ("23andMe data leak") and people are skipped; no name search (names like "Meta" match many items) | companies without an article get no tag; owners (P127 / P749) are hints only, because Wikidata does not date ownership |
| C0 | `edpb_news` (built in) | F country / every EDPB fine | the fining authority | a GDPR fine is addressed to the local establishment, so the body is registered in the authority's country; undated, so any dated source (the US parent's SEC filing) overrides it | fines against EU subsidiaries of US groups need the alias file to reach the parent |
| C1 | `sec_company_facts` | G revenue for the breach year, D / E / F address, B / C industry (SIC) / US public companies and subsidiaries of public companies | `www.sec.gov/files/company_tickers.json`, `data.sec.gov` submissions and companyfacts | match by exact name, else `config/sec_aliases/*.csv` (one file per starting point), else the Wikidata CIK; 10-K fiscal year of the breach, else nearest (year-gap rule) | needs `SEC_USER_AGENT`; XBRL revenue from about 2009; at most 10 requests a second |
| C1 | `propublica_990` | G total revenue, D / E / F address / US nonprofits still `Unknown` | `projects.propublica.org/nonprofits/api/v2` | EIN from C0, else a name search accepted only with exactly one same-name organization; tax year of the breach, else nearest | e-filed 990s from about 2011; credit unions file NCUA reports, not 990s |
| C1 | `research_notes_c1` | anything a person checked / companies the automatic steps miss | `research/<starting point>/c1_firmographics.jsonl` | one JSON object per finding, with its link; read like any other source | manual: news figures, parent companies, hand country tags |
| Filter | `filters.py` | Z with the reason | `config/filters.toml` | revenue $10M-$100M and USA; estimates never decide | - |
| C2 | (later) | M-T losses / only rows with Z = Yes | HHS OCR resolution agreements, NYDFS, FTC, SEC 8-K Item 1.05, settlement sites; EDPB fines already from Stage A | per incident, after the filter | bounds and bundles go to review |

## Checked and not automated

| Source | Result | Why not in the weekly run |
|---|---|---|
| Wikidata revenue (P2139) | 2 of 357 Wikipedia companies | too sparse and often rounded; kept in the hand-checked notes |
| VCDB (`github.com/vz-risk/VCDB`) | 47 of 104 matched, revenue for 3 | employee bands are only hints; the 3 revenues are in the notes |
| OpenCorporates | - | bot check; the API needs a token |
| Columbia databases (Data Axle, Orbis, PitchBook) | - | licensed: lookup by hand only, estimates only |
| Yahoo Finance | - | public companies only, already covered by SEC |

## Feature merge

All findings for a company are kept; the export takes, per field, the newest dated
value (`storage.latest_company_features`). Revenue chosen for one incident's year
(`for_incident_id`) wins for that incident. Undated tags (EDPB country, Wikidata)
lose to any dated filing.
