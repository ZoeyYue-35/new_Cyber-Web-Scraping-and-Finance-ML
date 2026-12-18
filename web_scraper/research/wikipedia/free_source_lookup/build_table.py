"""Second pass on the Wikipedia companies: one free source per company type, stop at the first hit.

Order (cheapest first):
  not one company / government        -> stop, out of scope for the revenue filter
  outside the US                      -> stop, fails the US-address filter (no revenue needed)
  public (now or at breach time)      -> SEC 10-K revenue for the breach year
  nonprofit                           -> IRS Form 990 total revenue (ProPublica Nonprofit Explorer)
  any type, if still missing          -> Wikidata revenue statement for the breach year
  still missing                       -> "not found in free sources" (Columbia library / paid next)
"""
import json
import sys

sys.path.insert(0, "../../../src")
from cyber_loss_pipeline.collectors.sec_company_facts import annual_revenue, company_features  # noqa: E402

LO, HI = 10_000_000, 100_000_000
C = json.load(open("classified.json"))
CACHE = json.load(open("../sec_cache.json"))["companies"]
CACHE.update(json.load(open("sec_new.json")))
MATCHED = json.load(open("matched_cik.json"))
PP = json.load(open("propublica.json"))

WRONG_CIK = {23675, 1533932}          # Con-way (not Central Hudson); Vantiv's Worldpay (not RBS WorldPay 2008)
PP_REJECT = {"South Shore Hospital, Massachusetts"}   # top hit was a New York hospital
PP_PARENT_NOTE = {
    "Advocate Medical Group": "Form 990 of Advocate Health and Hospitals Corp (parent system)",
    "Ascension": "Form 990 of Ascension Health Alliance (parent); system revenue is larger",
    "Mozilla": None,  # handled below
}


# US subsidiaries owned by an SEC filer at breach time: the parent's revenue decides the filter.
PARENT = {
    "AOL": (1468516, "AOL Inc. (NYSE) at the 2014 breach"),
    "Blizzard Entertainment": (718877, "Owned by Activision Blizzard"),
    "Countrywide Financial Corp": (70858, "Bought by Bank of America in July 2008"),
    "GE Money": (40545, "General Electric unit"),
    "HauteLook": (72333, "Owned by Nordstrom"),
    "Monster.com": (1020416, "Monster Worldwide (NYSE)"),
    "TD Ameritrade": (1173431, "TD Ameritrade Holding Corp (NYSE)"),
    "Trello": (1650372, "Owned by Atlassian (files 10-K)"),
    "Twitch": (1018724, "Owned by Amazon"),
    "Zappos": (1018724, "Owned by Amazon since 2009"),
    "Twitter": (1418091, "Twitter, Inc. (IPO Nov 2013)"),
    "Tumblr": (1011006, "Owned by Yahoo since June 2013"),
    "Washington Post": (104889, "The Washington Post Company (now Graham Holdings)"),
    "Michaels": (1593936, "Michaels Companies (IPO June 2014)"),
    "Dun & Bradstreet": (1115222, "Dun & Bradstreet Corp (NYSE) until 2019"),
}


def year_of(c):
    ys = [int(str(i["year"])[:4]) for i in c["incidents"] if i["year"]]
    return max(ys) if ys else None


def decide(revenue, gap, usa):
    """Filter result for one revenue figure (same rule as the pipeline's filter)."""
    if usa is False:
        return "No"
    if revenue is None:
        return "Unknown"
    in_range = LO <= revenue <= HI
    if gap is None or abs(gap) <= 1:
        if not usa:
            return "No" if not in_range else "Unknown"
        return "Yes" if in_range else "No"
    if gap > 0 and revenue > HI * 10:
        return "No"
    if gap < 0 and revenue > HI:
        return "No"
    return "Unknown"


rows = []
for c in C:
    name, year = c["company"], year_of(c)
    t, country = c["type"], c["country"]
    usa = True if country in ("USA", "Puerto Rico") else (None if country == "Unknown" else False)
    row = {
        "Company": name, "Revenue (USD)": None, "Source": "", "Status": "", "Source detail": "", "Source URL": "",
        "Company type": t.replace("_", " "), "Country": country, "Breach year(s)": ", ".join(sorted({str(i["year"]) for i in c["incidents"] if i["year"]})),
        "Revenue year": None, "Meets filters?": "Unknown", "Tagged by": c.get("tagged_by", ""), "Note": c.get("note", ""),
        "Next step": "",
    }
    # --- 1. out of scope
    if t == "not_company":
        row.update(Status="Not applicable: not one company", **{"Meets filters?": "Not applicable"})
        rows.append(row); continue
    if t == "government":
        row.update(Status="Not applicable: government body", **{"Meets filters?": "Not applicable",
                   "Next step": "Government budget, not revenue. Ask Prof. Arora whether to keep."})
        rows.append(row); continue
    # --- 2. outside the US: the address filter already fails
    if usa is False:
        row.update(Status="Not needed: outside the US", Source="Country tag", **{"Meets filters?": "No",
                   "Source detail": f"Country: {country} ({c.get('tagged_by', '')})"})
        rows.append(row); continue
    found = False
    # --- 3. SEC for public companies (or a public parent at breach time)
    cik = MATCHED.get(name) or (PARENT[name][0] if name in PARENT else c.get("cik"))
    if name in PARENT:
        row["Note"] = (row["Note"] + "; " if row["Note"] else "") + PARENT[name][1] + " (parent revenue used)"
    if cik and int(cik) not in WRONG_CIK and str(int(cik)) in CACHE:
        entry = CACHE[str(int(cik))]
        picked = annual_revenue(entry.get("facts") or {}, year)
        if picked:
            value, period, tag = picked
            fy = int(period[2:6])
            feats = company_features(int(cik), entry.get("submissions") or {}, entry.get("facts") or {}, year)
            row.update({"Revenue (USD)": value, "Revenue year": fy, "Source": "SEC",
                        "Source detail": f"{entry['submissions'].get('name')}, CIK {int(cik)}: {period}, tag {tag}",
                        "Source URL": f"https://www.sec.gov/cgi-bin/browse-edgar?action=getcompany&CIK={int(cik)}&type=10-K"})
            if feats.get("country") == "USA":
                usa = True
                row["Country"] = "USA" if feats.get("state_or_province") != "PR" else "Puerto Rico"
            found = True
    # --- 4. Form 990 for nonprofits
    if not found and t == "nonprofit" and name in PP and name not in PP_REJECT and PP[name]:
        org = PP[name][0]
        fil = {f["yr"]: f for f in org["filings"] if f.get("rev") is not None}
        if fil and year:
            best = min(fil, key=lambda y: (abs(y - year), y < year))
            f = fil[best]
            row.update({"Revenue (USD)": f["rev"], "Revenue year": best, "Source": "Form 990 (ProPublica)",
                        "Source detail": PP_PARENT_NOTE.get(name) or f"{org['name']} ({org['state']}), EIN {org['ein']}: total revenue, tax year {best}",
                        "Source URL": f"https://projects.propublica.org/nonprofits/organizations/{org['ein']}"})
            found = True
    # --- 5. Wikidata revenue statement
    if not found and c.get("wd_revenue") and year:
        best = min(c["wd_revenue"], key=lambda r: (abs(int(r["time"]) - year), int(r["time"]) < year))
        row.update({"Revenue (USD)": best["amount"], "Revenue year": int(best["time"]), "Source": "Wikidata",
                    "Source detail": f"Revenue statement on {c['qid']} for {best['time']}",
                    "Source URL": f"https://www.wikidata.org/wiki/{c['qid']}"})
        found = True
    if found:
        gap = row["Revenue year"] - year if (row["Revenue year"] and year) else None
        row["Meets filters?"] = decide(row["Revenue (USD)"], gap, usa)
        if gap is not None and abs(gap) > 1:
            row["Status"] = f"Found, but for {row['Revenue year']} ({abs(gap)} yr {'after' if gap > 0 else 'before'} breach)"
            if row["Meets filters?"] == "Unknown":
                row["Next step"] = "Need breach-year revenue (old 10-K text, Columbia library databases)."
        else:
            row["Status"] = "Found"
        if usa is None:
            row["Next step"] = (row["Next step"] + " Country unknown: check the address.").strip()
    else:
        row["Status"] = "Not found in free sources"
        row["Next step"] = "Try Data Axle or Orbis (free via Columbia Libraries); else Owler / Crunchbase / D&B (paid)."
    # special cases worth a human look
    if name == "Mozilla":
        row.update({"Meets filters?": "Unknown", "Status": "Found, needs check",
                    "Next step": "990 covers only Mozilla Foundation; the breached service ran under Mozilla Corporation (taxable subsidiary). Use consolidated revenue."})
    rows.append(row)

ORDER = {"Yes": 0, "Unknown": 1, "No": 2, "Not applicable": 3}
rows.sort(key=lambda r: (ORDER.get(r["Meets filters?"], 9), r["Status"] != "Found", r["Company"].casefold()))
json.dump(rows, open("company_table.json", "w"), indent=1, default=str)

from collections import Counter
print(len(rows))
print(Counter(r["Status"].split(":")[0].split(",")[0] for r in rows))
print(Counter(r["Source"] for r in rows))
print(Counter(r["Meets filters?"] for r in rows))
for r in rows:
    if r["Meets filters?"] in ("Yes",) or (r["Meets filters?"] == "Unknown" and r["Revenue (USD)"]):
        print(r["Meets filters?"], r["Company"], r["Revenue (USD)"], r["Revenue year"], r["Breach year(s)"], r["Source"], r["Status"])
