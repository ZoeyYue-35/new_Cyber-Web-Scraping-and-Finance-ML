"""Tag every company by type and country, and decide which free source to try first.

Inputs: companies.json (from the run's All Incidents sheet), wikidata.json (entities
linked from the Wikipedia list), manual tags below for rows with no usable page.
Output: classified.json
"""
import json
import re

wd = json.load(open("wikidata.json"))
E, LABELS = wd["entities"], wd["labels"]
comp = json.load(open("companies.json"))

INCIDENT_ITEM = {"Q1172486", "Q2904148", "Q4071928", "Q123684261", "Q28914147", "Q59193", "Q13406463"}
NONPROFIT = {"Q163740", "Q1194093", "Q240625", "Q18325436", "Q745877"}
GOVERNMENT = {"Q327333", "Q2659904", "Q28821169", "Q3957", "Q110376455", "Q5189488"}
COUNTRY = {"Q30": "USA", "Q16": "Canada", "Q145": "United Kingdom", "Q17": "Japan", "Q408": "Australia",
           "Q884": "South Korea", "Q148": "China", "Q142": "France", "Q183": "Germany", "Q29": "Spain",
           "Q668": "India", "Q159": "Russia", "Q801": "Israel", "Q334": "Singapore", "Q27": "Ireland",
           "Q33": "Finland", "Q34": "Sweden", "Q55": "Netherlands", "Q39": "Switzerland", "Q252": "Indonesia",
           "Q414": "Argentina", "Q794": "Iran", "Q804": "Panama", "Q26": "United Kingdom", "Q1054923": "Hong Kong",
           "Q8646": "Hong Kong", "Q23635": "Bermuda", "Q878": "United Arab Emirates", "Q664": "New Zealand"}

# type: public | private | nonprofit | government | not_company
# parent_cik: SEC filer whose revenue decides the filter (the company itself or its owner at breach time)
MANUAL = {
    "21st Century Oncology": ("private", "USA", None, "Private-equity owned cancer-care chain"),
    "Australian Clinical Labs (Medlab Pathology)": ("public", "Australia", None, "Listed on ASX"),
    "Golfzon": ("public", "South Korea", None, "Listed on KOSDAQ"),
    "Kido International": ("private", "United Kingdom", None, "London nursery chain"),
    "MediSecure": ("private", "Australia", None, ""),
    "Shadow PC": ("private", "France", None, ""),
    "Accendo Insurance Co": ("private", "USA", None, "Medicare Part D insurer owned by Rite Aid at the time"),
    "Advocate Medical Group": ("nonprofit", "USA", None, "Part of Advocate Health Care"),
    "Affinity Health Plan, Inc": ("nonprofit", "USA", None, "New York health plan"),
    "Ankle & Foot Center of Tampa Bay, Inc": ("private", "USA", None, "Podiatry practice, Florida"),
    "Apollo": ("private", "USA", None, "Apollo.io sales-data company"),
    "Auction.co.kr": ("private", "South Korea", None, "Owned by eBay Korea at the time"),
    "AvMed, Inc": ("nonprofit", "USA", None, "Florida health plan (non-profit at the time)"),
    "Bailey's Inc": ("private", "USA", None, ""),
    "CareFirst BlueCross Blue Shield - Maryland": ("nonprofit", "USA", None, "Blue Cross plan, Maryland"),
    "Central Coast Credit Union": ("nonprofit", "USA", None, "Credit union, California"),
    "Change Healthcare": ("public", "USA", 731766, "Owned by UnitedHealth Group at the 2024 breach"),
    "CheckPeople": ("private", "USA", None, "People-search site"),
    "Chinese gaming websites (three: Duowan, 7K7K, 178.com)": ("not_company", "China", None, "Three separate sites"),
    "Cutout.Pro": ("private", "China", None, ""),
    "CyberServe": ("private", "Israel", None, ""),
    "D. A. Davidson & Co": ("private", "USA", None, "Employee-owned broker-dealer, Montana"),
    "Data Processors International (MasterCard, Visa, Discover Financial Services and American Express)": ("private", "USA", None, "Card processor"),
    "Dedalus Biologie (a division of Dedalus Global )": ("private", "France", None, ""),
    "Diskunion": ("private", "Japan", None, ""),
    "Emergency Healthcare Physicians, Ltd": ("private", "USA", None, "Physician group, Illinois"),
    "Financial Business and Consumer Solutions (FBCS)": ("private", "USA", None, "Debt collector, Pennsylvania"),
    "Gamigo": ("private", "Germany", None, ""),
    "Grozio Chirurgija": ("private", "Lithuania", None, ""),
    "KitchenPal (iCuisto)": ("private", "Unknown", None, "Recipe app"),
    "KM.RU": ("private", "Russia", None, ""),
    "Korea Credit Bureau": ("private", "South Korea", None, ""),
    "LifeLabs": ("private", "Canada", None, ""),
    "Manipulated Caiman": ("not_company", "Mexico", None, "Name of a hacker group, not a victim company"),
    "Massive American business hack": ("not_company", "USA", None, "Many companies"),
    "Medibank & AHM": ("public", "Australia", None, "Listed on ASX"),
    "Medical Informatics Engineering": ("private", "USA", None, "Health-software company, Indiana"),
    "Militarysingles.com": ("private", "USA", None, "Dating site"),
    "NEC Networks, LLC": ("private", "USA", None, "CaptureRx pharmacy-services company, Texas"),
    "NTT Business Solutions": ("public", "Japan", None, "NTT group company"),
    "PayPay": ("private", "Japan", None, "SoftBank group company"),
    "Seacoast Radiology, PA": ("private", "USA", None, "Radiology practice, Florida"),
    "South Shore Hospital, Massachusetts": ("nonprofit", "USA", None, "Non-profit hospital"),
    "Southern California Medical-Legal Consultants": ("private", "USA", None, ""),
    "Tangerine Telecom": ("private", "Australia", None, ""),
    "TerraCom & YourTel": ("private", "USA", None, "Lifeline phone carriers, Oklahoma"),
    "Tic Hosting Solutions (known as Torchbyte)": ("private", "Unknown", None, ""),
    "Triple-S Salud, Inc": ("public", "Puerto Rico", 1171662, "Owned by Triple-S Management (NYSE) at the time"),
    "View Media": ("private", "Unknown", None, ""),
    "Writerspace.com": ("private", "USA", None, ""),
    "Xat.com": ("private", "Unknown", None, ""),
    "50 companies and government institutions": ("not_company", "Netherlands", None, "Many organisations"),
    "DonorView": ("private", "USA", None, "Donor-management software"),
    "FireEye": ("public", "USA", 1370880, "Listed on NASDAQ at the time"),
    "Gyft": ("public", "USA", 883980, "Owned by First Data at the time"),
    "Ititan Hosting Solutions": ("private", "Unknown", None, ""),
    "Japanet Takata": ("private", "Japan", None, ""),
    "Les Éditions Protégez-vous": ("nonprofit", "Canada", None, ""),
    "MyFitnessPal": ("public", "USA", 1336917, "Owned by Under Armour at the 2018 breach"),
    "PANDORA": ("public", "Denmark", None, "Pandora A/S jewellery (2025 breach)"),
    "Persol Carrier": ("public", "Japan", None, "Persol Holdings group company"),
    "Rosen Hotels": ("private", "USA", None, "Hotel group, Orlando"),
    "SlickWraps": ("private", "USA", None, "Phone-skin maker"),
    "Tetrad": ("private", "Canada", None, ""),
    # pages that describe the breach, not the company
    "EasyJet": ("public", "United Kingdom", None, "Listed on LSE"),
    "Sony Pictures": ("public", "USA", None, "Owned by Sony (Japan); parent revenue far above cap"),
    "23andMe": ("public", "USA", 1804591, "Listed on NASDAQ at the 2023 breach"),
    "Ashley Madison": ("private", "Canada", None, "Avid Life Media"),
    "Canvas": ("private", "USA", None, "Instructure (taken private 2024)"),
    "Epik": ("private", "USA", None, "Domain registrar"),
    "Exactis": ("private", "USA", None, "Marketing-data firm, Florida"),
    "Optus": ("public", "Australia", None, "Owned by Singtel"),
    "Sony PlayStation Network": ("public", "Japan", None, "Sony"),
    "Vastaamo": ("private", "Finland", None, ""),
    "Yahoo": ("public", "USA", 1011006, "Yahoo! Inc. (NASDAQ) at the time"),
    "Yahoo! Voices": ("public", "USA", 1011006, "Yahoo! Inc. (NASDAQ) at the time"),
    "Collection No. 1": ("not_company", "Unknown", None, "Compilation of many leaks"),
    "Evide data breach": ("private", "Ireland", None, ""),
    "Microsoft Exchange servers": ("not_company", "Unknown", None, "Thousands of organisations"),
    "Pandora Papers": ("not_company", "Unknown", None, "Leak of offshore-firm records"),
    "Paradise Papers": ("not_company", "Unknown", None, "Leak of offshore-firm records"),
    # Wikipedia links that point at the wrong thing
    "Memorial Healthcare System": ("government", "USA", None, "Public hospital district, Hollywood FL (link pointed to another system)"),
    "Restaurant Depot": ("private", "USA", None, "Jetro / Restaurant Depot"),
    "Facebook Marketplace": ("public", "USA", 1326801, "Meta"),
    "Crescent Health Inc. , Walgreens": ("public", "USA", 1618921, "Walgreens subsidiary"),
    "Central Hudson Gas & Electric": ("public", "USA", 23675, "Files its own 10-K (owned by Fortis)"),
    "Kroll Background America": ("private", "USA", None, ""),
    "Apple Health Medicaid": ("government", "USA", None, "Washington State Medicaid program"),
    "Inuvik hospital": ("government", "Canada", None, ""),
    "DC Health Link": ("government", "USA", None, "DC health-insurance exchange"),
    "NHS": ("government", "United Kingdom", None, ""),
    "New York City Health & Hospitals Corp": ("government", "USA", None, "City public-benefit corporation"),
    "Lincoln Medical & Mental Health Center": ("government", "USA", None, "NYC Health + Hospitals"),
    "UCLA Medical Center, Santa Monica": ("government", "USA", None, "University of California (state)"),
    "New York Taxis": ("government", "USA", None, "NYC Taxi & Limousine Commission data"),
    "Iranian banks (three: Saderat , Eghtesad Novin , and Saman )": ("not_company", "Iran", None, "Three banks"),
    "LinkedIn , eHarmony , Last.fm": ("not_company", "USA", None, "Three companies in one row"),
    "Earl Enterprises ( Buca di Beppo , Earl of Sandwich , Planet Hollywood , Chicken Guy, Mixology, Tequila Taqueria)": ("private", "USA", None, "Restaurant group, Orlando"),
    "Health Net — IBM": ("public", "USA", 916085, "Health Net (NYSE) at the time"),
    "Experian - T-Mobile US": ("public", "Ireland", None, "Experian plc"),
    "Starwood including Westin Hotels & Resorts and Sheraton Hotels and Resorts": ("public", "USA", 1048286, "Owned by Marriott at the 2018 disclosure"),
    "Ticketfly (subsidiary of Eventbrite )": ("public", "USA", 1475115, "Owned by Eventbrite (NYSE) at the 2018 breach"),
    "AerServ (subsidiary of InMobi )": ("private", "India", None, "InMobi"),
    "Nintendo ( Club Nintendo )": ("public", "Japan", None, ""),
    "Nintendo ( Nintendo Account )": ("public", "Japan", None, ""),
    "iiNet ( TPG Telecom )": ("public", "Australia", None, ""),
    "Apple, Inc. /BlueToad": ("public", "USA", 320193, ""),
    "Amazon Japan G.K": ("public", "Japan", None, "Amazon's Japanese subsidiary"),
    "Domino's Pizza (France)": ("private", "France", None, "French franchisee"),
    "Honda Canada": ("public", "Canada", None, "Honda group"),
    "BMO and Simplii": ("public", "Canada", None, "Bank of Montreal / CIBC (Canadian banks)"),
    "Desjardins": ("nonprofit", "Canada", None, "Cooperative"),
    "Lyca Mobile": ("private", "United Kingdom", None, ""),
    "Hilton Hotels": ("public", "USA", 1585689, ""),
}


def first(v):
    return v[0] if v else None


def wd_type(e):
    p31 = set(e.get("P31", [])) | set(e.get("P1454", []))
    if p31 & GOVERNMENT:
        return "government"
    if p31 & NONPROFIT:
        return "nonprofit"
    if e.get("P414") or "Q891723" in p31 or e.get("P5531"):
        return "public"
    return "private"


FILL = {
    "Deloitte": ("private", "United Kingdom"), "National Public Data": ("private", "USA"), "Roll20": ("private", "USA"),
    "Animal Jam": ("private", "USA"), "Betfair": ("public", "United Kingdom"), "Blank Media Games": ("private", "USA"),
    "CardSystems Solutions Inc. (MasterCard, Visa, Discover Financial Services and American Express)": ("private", "USA"),
    "China Software Developer Network": ("private", "China"), "ChoicePoint": ("public", "USA"), "Discord": ("private", "USA"),
    "Drupal": ("nonprofit", "USA"), "Dubsmash": ("private", "USA"), "ElasticSearch": ("not_company", "Unknown"),
    "Evernote": ("private", "USA"), "Formspring": ("private", "USA"), "goregrish.com": ("private", "Unknown"),
    "IKEA": ("private", "Sweden"), "MacRumors.com": ("private", "USA"), "MediaWorks New Zealand": ("private", "New Zealand"),
    "Now:Pensions": ("private", "United Kingdom"), "OGUsers": ("private", "Unknown"), "Orbitz": ("public", "USA"),
    "Popsugar": ("private", "USA"), "Premera": ("nonprofit", "USA"), "Scottrade": ("private", "USA"), "Slack": ("private", "USA"),
    "Spoutible": ("private", "USA"), "Steam": ("private", "USA"), "Taobao": ("public", "China"), "Ubuntu": ("private", "United Kingdom"),
    "Verifications.io (first leak)": ("private", "USA"), "Verifications.io (total leaks)": ("private", "USA"),
    "Aura": ("private", "USA"), "EyeWire": ("not_company", "USA"), "Justdial": ("public", "India"), "Truecaller": ("public", "Sweden"),
    "WordPress": ("private", "USA"), "HWL Ebsworth": ("private", "Australia"), "ADT": ("public", "USA"),
    "Fidelity National Information Services": ("public", "USA"),
}
FILL_CIK = {"Orbitz": 1324424}

out = []
for c in comp.values():
    name = c["name"]
    rec = {"company": name, "incidents": c["incidents"], "qid": c.get("qid")}
    e = E.get(c.get("qid") or "", {})
    usable = bool(e) and not (set(e.get("P31", [])) & INCIDENT_ITEM)
    if name in MANUAL:
        t, country, cik, note = MANUAL[name]
        rec.update(type=t, country=country, cik=cik, note=note, tagged_by="Claude (by name; please verify)")
    elif usable:
        country = COUNTRY.get(first(e.get("P17")), LABELS.get(first(e.get("P17")), "Unknown") if e.get("P17") else "Unknown")
        cik = int(e["P5531"][0]) if e.get("P5531") else None
        rec.update(type=wd_type(e), country=country, cik=cik, note="", tagged_by=f"Wikidata {c['qid']}")
        rec["wd_revenue"] = [r for r in e.get("P2139", []) if r.get("unit") == "Q4917" and r.get("time")]
        rec["ein"] = first(e.get("P1297"))
    else:
        rec.update(type="unclassified", country="Unknown", cik=None, note="", tagged_by="")
    if name in FILL:
        rec["type"], rec["country"] = FILL[name]
        rec["tagged_by"] = (rec.get("tagged_by") or "") + "; type/country by Claude (please verify)"
        if name in FILL_CIK:
            rec["cik"] = FILL_CIK[name]
    # incident-level country from SEC (already in the template) wins
    sec_country = next((i["country"] for i in c["incidents"] if i["country"]), None)
    if sec_country:
        rec["country"] = "USA" if sec_country == "USA" else sec_country
    out.append(rec)

json.dump(out, open("classified.json", "w"), indent=1)
from collections import Counter
print(Counter(r["type"] for r in out))
print([r["company"] for r in out if r["type"] == "unclassified"])
unk = [r for r in out if any(i["z"] == "Unknown" for i in r["incidents"])]
print("unknown companies by type/US:", Counter((r["type"], r["country"] == "USA") for r in unk))
print("countries missing:", [r["company"] for r in unk if r["country"] == "Unknown" and r["type"] != "not_company"])

cache = json.load(open("../sec_cache.json"))["companies"]
need_sec = sorted({r["cik"] for r in unk if r["country"] in ("USA", "Puerto Rico") and r.get("cik") and str(r["cik"]) not in cache})
print("SEC fetch needed:", len(need_sec), need_sec)
np_ = [(r["company"], r.get("ein")) for r in unk if r["type"] == "nonprofit" and r["country"] == "USA"]
print("US nonprofits:", np_)
priv = [r for r in unk if r["type"] == "private" and r["country"] == "USA"]
print("US private:", len(priv), "with Wikidata revenue:", sum(1 for r in priv if r.get("wd_revenue")))
