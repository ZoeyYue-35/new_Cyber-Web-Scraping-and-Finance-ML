# Standard enrichment flow (any starting point -> A-Z template)

Every starting point (Wikipedia #9, EDPB #7, California AG, HHS OCR ...) only has
to produce Stage A records: company name, incident date, and whatever the portal
gives (records, attack type, fine, source link). Everything after that is the
same chain for all portals, run company by company, cheapest step first, and
stopping at the first step that settles column Z.

Status: **In pipeline** = runs inside `python -m cyber_loss_pipeline --mode weekly`.
**Script** = code exists in `research/wikipedia/free_source_lookup/` but is not yet
a pipeline step. **Manual** = a person looks it up; results go into a JSON Lines
file read by the `research_notes_c1` collector, so they pass through the same
filters and export as automatic data.

| # | What it fills / which companies | Site and address | Method | Limits | Runnable now? |
|---|---|---|---|---|---|
| 0 | A, W, K, L, X, Y (and R, S for fines) / every incident | The starting point itself | Portal collector (Stage A) | Depends on the portal: Wikipedia has year only; EDPB titles have the decision date, not the breach date | In pipeline (Wikipedia, EDPB, California AG) |
| 1 | Type (public / private / nonprofit / government / not one company), country, parent at breach time, SEC CIK, EIN / every company | Wikidata API `https://www.wikidata.org/w/api.php` (`wbsearchentities`, `wbgetentities`) | Use the portal's own link to the company page when there is one (Wikipedia); otherwise search the name and accept only one exact label match. Properties P31 type, P17 / P159 country, P414 stock exchange, P5531 CIK, P1297 EIN, P127 / P749 owner / parent | Free, no key. Name search is ambiguous for small or foreign companies; about 80 of 357 Wikipedia companies needed a hand tag | Script (`classify.py`); name-search version to write |
| 2 | Stop rules / every company | none | Not one company or a government body: out of scope. Country not USA: Z = No, stop | No lookup needed. The time window is not applied (not in the Guide) | To write (a few lines) |
| 3 | G revenue for the breach year, D / E / F business address, B / C industry (SIC), H employees when filed / US public companies, and subsidiaries of public companies (parent's revenue) | SEC EDGAR: `https://www.sec.gov/files/company_tickers.json`, `https://data.sec.gov/submissions/CIK##########.json`, `https://data.sec.gov/api/xbrl/companyfacts/CIK##########.json` | Exact name match plus a hand-checked alias file, or the CIK from step 1; 10-K revenue whose fiscal year ends in the breach year (else nearest; year-gap rule) | Needs `SEC_USER_AGENT` (name + email); at most 10 requests a second; XBRL revenue only from about 2009; the ticker file lists current filers only (delisted companies need the CIK from step 1) | In pipeline (`sec_company_facts`) |
| 4 | G total revenue for the tax year, D / E / F address / US nonprofits (hospitals, universities, health plans, foundations) | ProPublica Nonprofit Explorer API: `https://projects.propublica.org/nonprofit-explorer/api/v2/search.json?q=NAME` and `.../api/v2/organizations/EIN.json` | EIN from step 1, else search name + state and check city / state | Free, no key. E-filed 990s from about 2011; same names in different states (South Shore Hospital case). Credit unions do not file a 990: use NCUA call reports instead | Script; to wire in |
| 5 | G revenue / still missing | Wikidata P2139 (revenue) with P585 (year) | Same call as step 1 | Sparse (2 hits out of 357); often rounded or old | Script |
| 6 | G revenue (rare), H employee band (hint) / still missing, US | VCDB: `https://github.com/vz-risk/VCDB` (`data/joined/vcdb.json.zip`) | Match victim names; read `victim.revenue.amount` and `victim.employee_count` | Revenue coded for 3 of 47 matches; employee band is a hint only and never sets Z; updated irregularly | Script |
| 7 | G revenue / US private companies still missing | Company website, press releases, news, Wikipedia infobox | One web search per company, in batches; copy the figure and its year exactly; save to the JSON Lines notes file | Manual and slow (about 13 companies per batch); news figures can be estimates (marked as such) | Manual |
| 8 | D / E / F registered address / US companies not in SEC or ProPublica | State AG breach notices (`https://oag.ca.gov/privacy/databreach/list`, Maine, Washington ...), HHS OCR breach portal `https://ocrportal.hhs.gov/ocr/breach/breach_frontpage.jsf` (state of the entity), state Secretary of State registries | Notice letters carry the company address; registries give the registered office | No common registry API; OpenCorporates has a bot check (not used) and its API needs a token | Partial (California AG collector in pipeline; others manual) |
| 9 | G revenue estimate (last resort, never sets Z alone) / still missing, US | Columbia Libraries: Data Axle Reference Solutions, Orbis; Columbia Business School: PitchBook | Log in with UNI, search the name, record the estimate and its year | Licensed: no bulk download or scraping; estimates, not reported figures | Manual |
| 10 | M-T losses, S regulation / only rows with Z = Yes | HHS OCR resolution agreements, NYDFS consent orders, FTC cases, SEC 8-K Item 1.05 (EDGAR full-text search `https://efts.sec.gov/LATEST/search-index?q=%22Item%201.05%22&forms=8-K`), class-action settlement sites, EDPB news fines | Per incident, after the filter | Many amounts are bounds or bundles: they go to review | Partial (`sec_edgar` 8-K collector by CIK; EDPB fines from #7) |

## Order to build it in (all free)

1. Steps 1 and 2 as one Stage C "C0" collector (Wikidata tags + stop rules). Every
   later step reads its tags.
2. Step 4 (ProPublica) as a C1 collector next to SEC.
3. Steps 5 and 6 as C1 fall-backs.
4. A "still Unknown" export (US, private, no revenue) as the worklist for steps 7
   and 9; findings go into `research/<portal>/c1_firmographics.jsonl`, read by
   `research_notes_c1`.
5. Step 10 for the Yes rows.
