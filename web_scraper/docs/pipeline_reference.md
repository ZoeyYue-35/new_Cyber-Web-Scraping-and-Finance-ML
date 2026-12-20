# Pipeline reference

Details moved out of the main README: other commands, how the A-Z template is built,
the output files and the JSON Lines input format. Start with `../README.md`.

## Other commands

Initialize an empty database:

```bash
python -m cyber_loss_pipeline --mode init
```

Import normalized, authorized JSONL records:

```bash
python -m cyber_loss_pipeline \
  --mode backfill \
  --input path/to/authorized_source_records.jsonl
```

Re-export without collecting:

```bash
python -m cyber_loss_pipeline --mode export
```

Human review of ambiguous observations:

```bash
# 1. Write open review items to data/review/review_queue_to_decide.csv
python -m cyber_loss_pipeline --mode review-export
# 2. Fill in decision (approve/reject), category, subcategory, reviewer, note
# 3. Apply the decisions (the whole file is validated before anything changes)
python -m cyber_loss_pipeline --mode review-import --input data/review/review_queue_to_decide.csv
```

An approved observation becomes model-ready only if it has an exact amount
(operator `=`) and a category other than `Unallocated Cyber Loss`. Decisions are
kept when sources are collected again and are logged in `review_decisions`.

Default database: `data/processed/cyber_loss.sqlite`

Default taxonomy: `config/taxonomy_mapping.csv`

## Professor's template and filters

The deliverable format comes from `Cyber_Loss_Research_Industries.xlsx`
(Scrape Template, columns A-Z) and Prof. Arora's email of Nov 23, 2026.

**Flow.** Collect everything raw, label, then summarise:

1. Stage A collectors list incidents (company, dates, records affected, attack type,
   exposed data types). Nothing is filtered here: these sites have no revenue.
2. Stage C0 collectors tag each company (type, country, CIK, EIN); Stage C1 collectors
   add revenue, employees, NAICS, address. They always run before C2/C3.
3. After C0 and C1 every company gets `filter_status` = Yes / No / Unknown from
   `config/filters.toml` (revenue $10M-$100M, USA; the Guide has no time window). C2/C3 collectors should loop over `context.companies_to_enrich()`,
   which drops only the clear "No" companies.
4. Each $ amount is stored once in the ledger with the source's own wording.
   `config/taxonomy_mapping.csv` maps the wording to a template cost column:
   M business interruption, N legal, O forensic / incident response,
   P PR & communication, Q hardware, R fines (regulation goes to S),
   T other costs per the coverage cost mapping (description in U).
   Exact terms are tried first, then keywords ("attorney" -> N). Wording that
   spans two columns ("legal and forensic costs"), ambiguous words ("settlement",
   "ransom"), and fines with no named regulation go to the review queue instead
   of being guessed.
5. `incident_template.xlsx` sums the counted amounts per incident and column;
   V is an Excel formula over M-R and T. Amounts that were not counted are shown
   in `Amounts Not Yet Counted ($)` with the reason, so nothing disappears.

Sheets: `Scrape Template` (only Z = Yes), `All Incidents` (everything, with the
filter reason), `Cost Mapping` (the wording table), `How to Read`.

Changing `config/filters.toml` or the mapping only needs
`python -m cyber_loss_pipeline --mode export`; no re-scraping.

Collector fields for the template: `individuals_affected` (K), `attack_type` (X),
`data_types_exposed` (L, normalised to PII / PCI / PHI), loss `regulation` (S), and
company features `registered_address` (D), `state_or_province` (E), `country` (F),
`revenue` (G), `employees` (H), `naics_code` (B, C), `records_stored_total` (I),
`records_stored_types` or `pii_records` / `pci_records` / `phi_records` (J).

## Output files

- `incident_template.xlsx`: the Professor's Scrape Template (see above).
- `loss_observations.xlsx`: a single `Loss Observations` sheet, one row per
  monetary evidence observation and exactly 23 fields; includes the source URL,
  evidence locator, raw observed term, amount bound, cumulative flag, snapshot
  status, and review/model-readiness flags.
- `company_features.csv`: fixed X-variable fields aligned to the supplied report,
  one row per company. Public SEC features are populated where available;
  self-reported and control fields stay blank unless a source explicitly supplies
  them. Contact emails and phone numbers are not included as model features.
- `incidents.csv`: incident candidates, including notices without a disclosed loss.
- `incident_sources.csv`: source IDs, source URLs, content hashes, and fetch times.
- `loss_observations.csv`: machine-readable copy of the full observation table.
- `review_queue.csv`: ambiguous or low-confidence observations requiring review.
- `model_input_wide.csv`: one incident per row, X firmographics plus approved
  current Y loss totals. `needs_review`, bounds, and older cumulative snapshots are
  excluded from model-ready totals.

The fixed `Loss Observations` column order is:

`Observation ID`, `Incident ID`, `Company`, `Event`, `Observation Date`,
`Period Start`, `Period End`, `Target Field`, `Template Column`, `Observed Term`,
`Amount`, `Currency`, `Operator`, `Amount Type`, `Cumulative?`, `Current Snapshot?`,
`Model Ready?`, `Classification Confidence`, `Regulation`, `Evidence Summary`,
`Source URL`, `Source Location`, `Retrieved At`.

## JSONL input contract

Each line is one source record. A source record can contain zero or more loss
observations and optional company features:

```json
{
  "source_name": "source_key",
  "source_record_id": "stable-record-id",
  "incident_key": "stable-incident-id",
  "source_url": "https://example.org/record/stable-record-id",
  "company_name": "Company name as reported",
  "event": "Named incident",
  "incident_date": "2025-01-15",
  "published_date": "2025-02-01",
  "company_features": {
    "industry": "Industry as reported",
    "revenue": "125000000",
    "revenue_currency": "USD",
    "revenue_period": "2024-12-31"
  },
  "losses": [
    {
      "amount": "125000.00",
      "currency": "USD",
      "reported_term": "Forensic investigation costs",
      "operator": "=",
      "amount_type": "Actual / incurred",
      "cumulative": false,
      "evidence_text": "Short source-backed evidence excerpt",
      "evidence_locator": "page 4",
      "review_status": "needs_review"
    }
  ]
}
```

Use `null` or omit unknown values. Do not encode missing monetary amounts as zero.
An observation with no confident taxonomy match is exported as `Unallocated Cyber
Loss` and added to the review queue. Only confirmed or approved exact mappings with
an exact amount can enter model-ready totals.

The JSONL `company_features` object can supply any of the `company_features.csv` fields
using their snake_case column keys. Unsupported keys are ignored rather than
silently treated as model variables.
