# Starting point #7: European data protection authorities (via the EDPB news list)

Prof. Arora's source #7 is the European data protection authorities. We start
from the EDPB website, because it collects the national authorities' decisions
in one place.

```
EDPB news list (Stage A)  ->  C0 country rule  ->  C1 SEC (US parents)  ->  filter (Z)  ->  A-Z template
 who was fined, amount,        authority's         revenue, US address      Yes / No /
 authority, date, link         country             via the alias file       Unknown
```

The enrichment steps are the shared ones (`docs/standard_enrichment_flow.md`); this
folder only holds the saved copy of the list for this starting point.

## Which EDPB page, and why

| Page | What it has | Used? |
|---|---|---|
| [Register of final one-stop-shop decisions](https://www.edpb.europa.eu/registers/register-of-final-one-stop-shop-decisions_en) | About 1,600 decisions (70 with a fine): decision id, date, lead authority, GDPR articles, outcome, a PDF | No: **no company name and no amount** on the page; most PDFs are redacted |
| [News, filtered to National News and One-Stop-Shop News](https://www.edpb.europa.eu/news_en) | National authorities' press releases; the title usually names the company and the fine | **Yes** |

## Run it

From `web_scraper/` (after `python -m pip install -e .`):

```bash
# Offline: the list saved on 2026-12-19 + the SEC data saved on 2026-12-18 (research/edpb/sec_cache.json)
python -m cyber_loss_pipeline --mode weekly --sources research/edpb/sources_edpb.toml \
    --db research/edpb/output/edpb.sqlite --output-dir research/edpb/output

# Live: today's EDPB list + live SEC data (20-30 minutes: the site throttles)
export SEC_USER_AGENT="Your Name your.email@columbia.edu"
python -m cyber_loss_pipeline --mode weekly
# Weekly and accumulating (skips when page 1 has nothing new):
python -m cyber_loss_pipeline --mode weekly --db data/weekly/cyber_loss.sqlite \
    --output-dir data/weekly/output --state data/weekly/state.json
```

## Files

| File | What it is |
|---|---|
| `edpb_news_saved.html` | All 130 news cards (119 National, 11 One-Stop-Shop) read on 2026-12-19: type, country, title, link, date, in the page's own markup |
| `sec_cache.json` | SEC data saved 2026-12-18: the full ticker list and the filings of the US parents matched (Meta, Alphabet, Microsoft, Uber) |
| `sources_edpb.toml` | The offline run's source list. Fined EU subsidiaries are mapped to their US parent in `config/sec_aliases/edpb.csv` (Meta, Google/Alphabet, MTCH/Match Group, Xandr/Microsoft, IQVIA, Uber) |
| `output/incident_template.xlsx` | Result in the Professor's A-Z format |

## Result of the run (2026-12-19): the full list

* **130 cards read: everything the list has.** All 119 National News items (March 2024
  to December 2026) and all 11 One-Stop-Shop News items. In the afternoon, pages
  `page=3` to `6` answered only with the site's "Server inaccessibility" page; they
  opened in the evening and were added, so the saved copy is complete.
* **98 fine notices** kept (titles with "fine" / "sanction"; 6 other news items
  dropped); 26 more fine notices skipped because the title names nobody (for
  example "administrative fine of 5 700 EUR for failure to implement ...").
  **70 of the 98 name a company or public body**; 61 give an amount.
* Fined bodies are almost all European: Italy 26, France 16, Poland 13, Greece 7,
  Norway 6, Iceland 6, Finland 5, Sweden 4, others 9 (country of the fining authority;
  read from the title when the card has no flag).

**Filter waterfall (98 fine notices):**

| Step | Left | Excluded | What was excluded |
|---|---|---|---|
| News items on the list | 130 | | |
| Not about a fine | 124 | 6 | opinions, announcements, a rejected complaint |
| Title does not say who was fined | 98 | 26 | e.g. "fine of 5 700 EUR for failure to implement ..." |
| Registered outside the US | 6 | 92 | European companies and public bodies (country of the fining authority) |
| Revenue $10M-$100M | **0** | 6 | all US groups far above $100M: Google/Alphabet (twice), Meta, Uber (twice), Xandr/Microsoft |

By incident: 0 Yes, 98 No, 0 Unknown. IQVIA and Match Group (MTCH) have aliases to their
US parent but are not in the saved SEC data, so offline they keep the fining authority's
country; a live run adds them as US groups above $100M (still No).

**Takeaway:** good for fines (columns R and S) and for EU actions against US
companies, but it yields almost no US companies with $10M-$100M revenue.

## Rules worth knowing

* **Date.** Column W holds the decision / press-release date, not the breach date
  (usually 1-3 years earlier; it is in the press release text).
* **Fine amount.** Taken from the title in its own currency (EUR, ISK, NOK ...).
  The template only counts USD amounts, so these show under "Not yet counted"
  until a currency conversion is agreed.
* **Country rule.** A GDPR fine is addressed to the body established in the authority's
  country, so that is taken as its registered country (column F). The tag is undated:
  any dated source wins, so a US parent's SEC filing gives USA for Meta, Uber etc.
* **Unnamed bodies** ("a company", "courier company", "private individual") stay in
  the database with `named = false` in the raw record and their country in the name
  ("a company [Italy]"), so unnamed bodies in different countries are not merged into
  one company; they cannot be looked up, but
  the country rule still applies to them.
* **Throttling.** The site answers fast requests with an error page (HTTP 200).
  The collector waits `delay_seconds` (4) between pages and up to 3 minutes before
  a retry; `retries` (5) tries per page.
