# SEC name aliases, one file per starting point

The SEC step (`collectors/sec_company_facts.py`) matches a company to its SEC filer only
when the name matches exactly and uniquely. Each file here adds hand-checked matches for
names that do not: renamed companies (Facebook -> Meta), brands of a parent
(Instagram -> Meta), names SEC writes differently.

`config/sources.toml` reads every `*.csv` in this folder (`aliases_path = "config/sec_aliases/*.csv"`).
A new starting point adds its own `<source>.csv`; it never edits another source's file.

Columns: `company_name` (as the starting point writes it), `cik`, `sec_title` (SEC's name,
for people checking), `note` (why the match is right). Check each row on
https://www.sec.gov/cgi-bin/browse-edgar?action=getcompany&CIK=<cik> before adding it.
