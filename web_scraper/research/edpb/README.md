# Starting point #7: European data protection authorities (via the EDPB news list)

Prof. Arora's source #7 is the European data protection authorities. We start
from the EDPB website, because it collects the national authorities' decisions
in one place.

```
EDPB news list (Stage A)  ->  SEC company facts (C1)  ->  filter (column Z)  ->  A-Z template
 company in the title,         revenue, address for        Yes / No / Unknown     incident_template.xlsx
 fine amount, authority,       US parents (alias file)
 date, press-release link
```

## Which EDPB page, and why

| Page | What it has | Used? |
|---|---|---|
| [Register of final one-stop-shop decisions](https://www.edpb.europa.eu/registers/register-of-final-one-stop-shop-decisions_en) | About 1,600 decisions (70 with a fine): decision id, date, lead authority, GDPR articles, outcome, a PDF | No: **no company name and no amount** on the page; most PDFs are redacted |
| [News, filtered to National News and One-Stop-Shop News](https://www.edpb.europa.eu/news_en) | National authorities' press releases; the title usually names the company and the fine | **Yes** |

## Run it

From `web_scraper/` (after `python -m pip install -e .`):

```bash
# Offline: the list saved on 2026-12-19 + the SEC cache saved for the Wikipedia run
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
| `edpb_news_saved.html` | 66 news cards read on 2026-12-19 (type, country, title, link, date), in the page's own markup |
| `sec_name_aliases.csv` | Fined name -> SEC parent: Meta, Google (Alphabet), MTCH (Match Group), Xandr (Microsoft), IQVIA, Uber |
| `sources_edpb.toml` | The offline run's source list |
| `output/incident_template.xlsx` | Result in the Professor's A-Z format |

## Result of the run (2026-12-19)

* **66 cards read**: National News pages 1-3 and 8 (`page=0` to `2` and `7` in the address; 48 + 7) and all 11 One-Stop-Shop
  News items. National News pages 4-7 (`page=3` to `6`; about 64 items, roughly May 2024 to
  Nov 2025) answered only with the site's "Server inaccessibility" page all day,
  in the browser too. The collector skips such a page and records it, and the
  weekly run tries again next time.
* **59 fine notices** kept (titles with "fine" / "sanction"); 3 skipped because the
  title names nobody. **42 name a company or body**; 44 give an amount.
* Fined bodies are almost all European: 12 authorities (IT, PL, FR, IE, NO, GR,
  IS, SE, FI, NL, ES and one without a flag).
* Filter (column Z): **0 Yes, 5 No, 54 Unknown.** The 5 No are EU fines against US
  groups (Google/Alphabet, Meta, Uber twice, Xandr/Microsoft): revenue far above
  $100M. Live SEC adds IQVIA and Match Group (not in the offline cache): also No.
  The Unknown rows are European companies: the standard enrichment flow
  (`docs/standard_enrichment_flow.md`, step 2) marks them "not USA".

**Takeaway:** good for fines (columns R and S) and for EU actions against US
companies, but it yields almost no US companies with $10M-$100M revenue.

## Rules worth knowing

* **Date.** Column W holds the decision / press-release date, not the breach date
  (usually 1-3 years earlier; it is in the press release text).
* **Fine amount.** Taken from the title in its own currency (EUR, ISK, NOK ...).
  The template only counts USD amounts, so these show under "Not yet counted"
  until a currency conversion is agreed.
* **Unnamed bodies** ("a company", "courier company", "private individual") stay in
  the database with `named = false` in the raw record; they cannot be looked up.
* **Throttling.** The site answers fast requests with an error page (HTTP 200).
  The collector waits `delay_seconds` (4) between pages and up to 3 minutes before
  a retry; `retries` (5) tries per page.
