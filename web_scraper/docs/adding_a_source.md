# Adding a starting point

A starting point is a source that lists incidents (who was breached, when, how many
records). Everything after it is shared and already in `main`: the C0/C1 enrichment
(Wikidata, SEC 10-K, Form 990, hand-checked notes), the filter (column Z), the A-Z
export and the weekly run. A new starting point only adds its own files and edits none
of the shared ones, so it can be reviewed on its own and two people can add sources
at the same time without merge conflicts.

## The files a starting point owns

Replace `<source>` with a short name such as `hhs_ocr` or `state_ag`.

| File | What goes in it | Required |
|---|---|---|
| `config/sources.d/<source>.toml` | Its `[[sources]]` block(s): which collector, where the data is, settings | yes |
| `research/<source>/README.md` | Where the data comes from, method, limits, results and the filter waterfall | yes |
| `research/<source>/...` | The scraper script if it is standalone (path A) and its `requirements.txt`, saved copies, notes files | as needed |
| `src/cyber_loss_pipeline/collectors/<source>.py` | Only for path B: a collector class | path B |
| `tests/test_<source>.py` (+ `tests/fixtures/<source>_*`) | Parsing tests on a saved sample, no internet | yes |
| `config/sec_aliases/<source>.csv` | Hand-checked name -> SEC CIK matches for names that do not match exactly | if needed |

Branch name: `feature/source-<source>`. Open one pull request into `main` with these files.
Before opening it, check that it touches no other file:

```bash
git diff --stat main...HEAD     # should list only the files above
```

## Path A: keep the scraper as it is, import its output (no Python class)

Use this when a scraper already exists (any language, any structure). It only has to
write one CSV or JSONL file with one row per incident.

1. Put the scraper in `research/<source>/` (for example `research/<source>/scrape.py`),
   or keep it elsewhere and commit only its output file.
2. Add `config/sources.d/<source>.toml`:

   ```toml
   [[sources]]
   key = "<source>"
   name = "Readable name of the source"
   landing_url = "https://the.source/page"
   role = "starting_point"
   enabled = true
   collector = "incident_file"
   path = "research/<source>/latest.csv"          # relative to web_scraper/
   # So the weekly run re-scrapes first (leave out to import the committed file as is):
   command = ["python", "research/<source>/scrape.py", "--out", "research/<source>/latest.csv"]

   # Your column name for each pipeline field; leave out the ones that already match.
   [sources.columns]
   company_name = "Organization Name"
   incident_date = "Date of Breach"
   individuals_affected = "Residents Affected"
   source_url = "Notice Link"
   ```

   Fields the pipeline understands: `company_name` (the only required one),
   `incident_date`, `published_date`, `individuals_affected`, `attack_type`,
   `data_types_exposed`, `incident_type`, `event`, `source_url`, `source_record_id`,
   and any company fact such as `country`, `state_or_province`, `registered_address`,
   `revenue` (+ `as_of_date`), `naics_code`, `wikipedia_title`, `sec_cik`, `ein`.
   A misspelled field name stops the run with an error instead of being ignored.
3. Run it and check the counts and the template:

   ```bash
   python -m cyber_loss_pipeline --mode weekly --db /tmp/try.sqlite --output-dir /tmp/try
   ```

If the scraper needs packages the pipeline does not already use, list them in
`research/<source>/requirements.txt`; the weekly run installs every such file before
it starts. (Already installed: `beautifulsoup4`, `openpyxl`.)

## Path B: write a collector class

Use this when writing the scraper from scratch, or when the source needs more than a
flat table (losses with evidence, several pages per incident, a cheap version check
for the weekly run). The class goes in `collectors/<source>.py`; it is imported
automatically. Follow `docs/collector_development_guide.md` and copy the shape of
`collectors/wikipedia_breaches.py` or `collectors/edpb_news.py`. Then add
`config/sources.d/<source>.toml` with `collector = "<your register key>"`.

Implement `probe_version()` if the source can tell cheaply whether it changed (a
revision id, a last-modified date, a hash of page 1). Without it the weekly run
always re-reads the source; unchanged rows are still not enriched again.

## What a starting point should provide, so the shared steps can use it

| Give this | So that |
|---|---|
| The company name as the source writes it | SEC exact-name match (C1), Form 990 name search, the template |
| `incident_date` (year is enough) | Revenue is taken for the breach year (year-gap rule) |
| `source_url` per row | Every number in the A-Z file links to where it came from |
| `wikipedia_title`, if the source links to the company's article | C0 tags the company from Wikidata (type, country, SEC CIK, EIN). Without it C0 skips the company; C1 still runs by name |
| `country` / `state_or_province`, if the source says where the company is registered | Companies outside the US are settled (`No`) before any revenue lookup |
| `config/sec_aliases/<source>.csv` rows for brands and subsidiaries | They are judged on the parent's revenue |

Never fill a field the source does not give. Blank stays blank; `Unknown` in column Z
says what is missing.

## After the merge

Nothing else to do. The next Monday run finds a starting point with no saved version,
reads it, and enriches only its incidents; the results appear on the `weekly-data`
branch next to the others. To try it before merging: Actions > "Weekly scrape" > Run
workflow on your branch. The results are attached to that run, and nothing is committed.

Rules that apply to every source: free and public only (paid sources need the
Professor's approval), no CAPTCHA or bot check is bypassed, respect the site's rate
limits, and keep personal data to what the template needs.
