# Web-Scraping-and-Finance-ML

| Folder | What it is |
|---|---|
| `web_scraper/` | Cyber-incident scraper: one starting point per source (`web_scraper/config/sources.d/`), standard enrichment (Wikidata, SEC, Form 990), the Professor's filters and A-Z template. Start with `web_scraper/README.md`; to add a source, `web_scraper/docs/adding_a_source.md`. Runs weekly via `.github/workflows/weekly-scrape.yml`; results are on the `weekly-data` branch. |
| `modeling_code/` | Loss models |
| `ML/`, `Data/` | Model work and data |
