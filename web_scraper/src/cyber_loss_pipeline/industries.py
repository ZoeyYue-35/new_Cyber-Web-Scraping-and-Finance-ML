"""The 20 NAICS sectors from the Industries sheet (template columns B and C)."""
from __future__ import annotations

NAICS_SECTORS = (
    ("11", "Agriculture, Forestry, Fishing and Hunting"),
    ("21", "Mining, Quarrying, and Oil and Gas Extraction"),
    ("22", "Utilities"),
    ("23", "Construction"),
    ("31-33", "Manufacturing"),
    ("42", "Wholesale Trade"),
    ("44-45", "Retail Trade"),
    ("48-49", "Transportation and Warehousing"),
    ("51", "Information"),
    ("52", "Finance and Insurance"),
    ("53", "Real Estate and Rental and Leasing"),
    ("54", "Professional, Scientific, and Technical Services"),
    ("55", "Management of Companies and Enterprises"),
    ("56", "Administrative and Support and Waste Management and Remediation Services"),
    ("61", "Educational Services"),
    ("62", "Health Care and Social Assistance"),
    ("71", "Arts, Entertainment, and Recreation"),
    ("72", "Accommodation and Food Services"),
    ("81", "Other Services (except Public Administration)"),
    ("92", "Public Administration"),
)

_BY_TWO_DIGITS: dict[str, tuple[str, str]] = {}
for _code, _name in NAICS_SECTORS:
    if "-" in _code:
        start, end = (int(part) for part in _code.split("-"))
        for number in range(start, end + 1):
            _BY_TWO_DIGITS[str(number)] = (_code, _name)
    else:
        _BY_TWO_DIGITS[_code] = (_code, _name)


def sector_for_naics(naics_code: object) -> tuple[str, str] | None:
    """('31-33', 'Manufacturing') for any NAICS code starting 31, 32 or 33."""
    digits = "".join(ch for ch in str(naics_code or "") if ch.isdigit())
    if len(digits) < 2:
        return None
    return _BY_TWO_DIGITS.get(digits[:2])
