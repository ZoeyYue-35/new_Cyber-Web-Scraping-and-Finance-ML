# Pilot: one full pass through the pipeline (Dec 4, 2026)

Goal: show what a filled A-Z row looks like and learn where each column can be
found, before writing more scrapers.

**Input**
- `california_ag_pilot.csv`: real California AG notices. It holds the 78 notices
  published 2026-11-02 to 2026-12-03 and 2 older notices (DAP Health, Omni Family
  Health). The older two were added because they already have public settlement
  amounts.
- `c1_firmographics.jsonl`: revenue, address, NAICS and notice details for 5
  companies, checked by hand. Every line has its source URL.
- `c2_losses.jsonl`: loss amounts found for those companies.
- `source_coverage.md`: which of the Professor's source categories were checked
  for these 5 companies (Dec 6) and what each one gave.

**Run** (from `web_scraper/`)

    python -m cyber_loss_pipeline --mode weekly --sources research/pilot/sources_pilot.toml \
        --db research/pilot/output/pilot.sqlite --output-dir research/pilot/output

**Result** (`output/incident_template.xlsx`)

| Company | Revenue (source) | Z | Costs found |
|---|---|---|---|
| Valley Family Health Care | $36.7M (Form 990, FYE Jan 2026) | Yes | none published yet |
| Center Theatre Group of LA | $44.2M (Form 990, FYE Jun 2025) | Yes | none published yet |
| Proliance Surgeons | vendor estimates conflict ($25M to $1B), so left blank | Unknown | 2026 incident: none yet. A $4.45M settlement exists for its 2023 incident, which is not on the list, so the pipeline skips it. |
| Omni Family Health | $139.0M (Form 990, FYE Mar 2024) | No | $6.5M class-action settlement goes to N |
| DAP Health | $218.9M (Form 990, FYE Jun 2024) | No | $1.3M class-action settlement goes to N |

**What we learned**
- A state AG list only gives A (company), W (date) and Y (source). Everything
  else needs other sources.
- Nonprofits are easy to size: Form 990 revenue is public (ProPublica). Private
  companies are not: free data vendors disagree by 10x or more.
- Recent incidents (2026) have no dollar amounts yet. Lawsuits take about 1-2
  years to settle.
- The public amounts we found are class-action settlements (N). Forensic, PR,
  hardware and business interruption costs (O, P, Q, M) are almost never
  published by private companies. This matches the Advisen statistics: only
  about 11% of cases have any amount.
- In this pilot, the companies with known settlements are above $100M revenue.
