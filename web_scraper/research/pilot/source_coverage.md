# Source coverage check (Dec 6, 2026)

Every source category on the Professor's Guide sheet was checked for the 5
pilot companies: Valley Family Health Care (VFHC), Center Theatre Group (CTG),
Proliance Surgeons, Omni Family Health and DAP Health.

| # | Professor's source | What we checked | Result for the 5 companies | Fills |
|---|---|---|---|---|
| 1 | State AG list: California | oag.ca.gov breach list (CSV) | All 5 listed: company + dates only | A, W, Y |
| 2 | State AG list: Maine | maine.gov data-breach page | **Public database offline** (site notice: taken down after abuse; requests by email only) | none |
| 3 | State AG list: Washington | atg.wa.gov table, all 39 pages | Proliance **2023** incident only (329,291 WA residents, data types). 2026 incident and the other 4 not listed | K (state subset), L |
| 4 | State AG list: Texas | oag.my.site.com report page (723 recent reports) | Proliance 2026: 6,255 Texans, data types, filed address. Others not listed | L, D |
| 5 | State AG list: Massachusetts | mass.gov notices and yearly report | Proliance 2026 notice letter (no. 2026-2110); no counts or $ in the letter | Y |
| 6 | HHS OCR breach portal | under-investigation list (all 682) + archive name search | Omni 468,344; DAP 129,048; Proliance 2023 437,392; VFHC only an earlier Jan 2026 incident (4,300); VFHC Mar 2026 and Proliance 2026 not posted yet; CTG not a HIPAA entity | K, X |
| 7 | HHS OCR resolution agreements | hhs.gov agreements list + web search | None for these 5 | (R) none |
| 8 | NYDFS enforcement | web search | None (none is NY-regulated) | (R) none |
| 9 | FTC data-security cases | web search | None | (R) none |
| 10 | SEC enforcement / 8-K Item 1.05 | EDGAR full-text search | None of the 5 files with the SEC; Proliance appears only in other companies' filings | none |
| 11 | Court records / class-action sites | classaction.org, openclassactions, court filings | Omni $6.5M (final approval), DAP $1.3M (preliminary approval), Proliance 2023 $4.45M (King County 23-2-23579-7). 2026 incidents: only law-firm "investigations", no suit found | N |
| 12 | Press releases, notice letters, news | CTG letter (CA AG), Proliance web notice, VFHC notice (via news), HIPAA Journal | Facts about what happened and data types; **no dollar figures** for downtime, forensics, PR or hardware | L, X |
| 13 | Company website, state registries, IRS 990, data providers | ProPublica 990s, GuideStar, 501c3lookup, ZoomInfo and others; CA bizfile; OpenCorporates | 990 revenue for the 4 nonprofits. **CA bizfile and OpenCorporates are behind bot checks** (not scrapable). Vendor revenue for Proliance conflicts ($25M to $1B) | B-H |
| - | Privacy Rights Clearinghouse | not accessed | Licensed dataset; needs an access request | - |

Main gaps: M, O, P, Q (business interruption, forensics, PR, hardware) were
found for **none** of the 5 companies. R (fines) was found for none. The only
dollar amounts are class-action settlements (N).
