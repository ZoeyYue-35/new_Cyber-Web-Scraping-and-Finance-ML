from __future__ import annotations

COMPANY_FEATURE_COLUMNS = (
    ("CIK", "company_cik"),
    ("Ticker", "ticker"),
    ("Location", "location"),
    ("Registered Address", "registered_address"),
    ("Country", "country"),
    ("State / Province", "state_or_province"),
    ("Industry", "industry"),
    ("NAICS Code", "naics_code"),
    ("SIC Code", "industry_code"),
    ("Revenue (Latest FY)", "revenue"),
    ("Revenue Currency", "revenue_currency"),
    ("Revenue FY-1", "revenue_fy_minus_1"),
    ("Revenue FY-2", "revenue_fy_minus_2"),
    ("Revenue Period", "revenue_period"),
    ("Employee Count", "employees"),
    ("Publicly Traded", "publicly_traded"),
    ("Breached in Past 6 Months", "breached_past_6_months"),
    ("Cyber Incidents in Past 6 Months", "incidents_past_6_months"),
    ("Most Recent Incident Cause", "most_recent_incident_cause"),
    ("Total Data Records Stored", "records_stored_total"),
    ("Types of Records Stored", "records_stored_types"),
    ("PCI Records", "pci_records"),
    ("PHI Records", "phi_records"),
    ("PII Records", "pii_records"),
    ("Processes Customer Data", "processes_customer_data"),
    ("Provides Financial Advice", "provides_financial_advice"),
    ("Handles Healthcare / Patient Data", "handles_healthcare_data"),
    ("Financial Institution / Transactions", "financial_institution"),
    ("California Operations", "california_operations"),
    ("Biometric Data", "biometric_data"),
    ("New York Operations", "new_york_operations"),
    ("NYDFS Applicable", "nydfs_applicable"),
    ("EU Operations", "eu_operations"),
    ("UK Operations", "uk_operations"),
    ("Canada Operations", "canada_operations"),
    ("India Operations", "india_operations"),
    ("Mexico Operations", "mexico_operations"),
    ("Potentially Applicable Regulations", "applicable_regulations"),
    ("Active Cyber Insurance", "active_cyber_insurance"),
    ("Insurance Provider", "insurance_provider"),
    ("Business Interruption Coverage", "business_interruption_coverage"),
    ("Income / Profit Loss Coverage", "income_profit_loss_coverage"),
    ("Contingent Business Interruption Coverage", "contingent_bi_coverage"),
    ("Continuing Expenses Coverage", "continuing_expenses_coverage"),
    ("Ransomware Coverage", "ransomware_coverage"),
    ("System Failure Coverage", "system_failure_coverage"),
    ("Penetration Test", "penetration_test"),
    ("NIST Framework Assessment", "nist_assessment"),
    ("CIS Controls Assessment", "cis_assessment"),
    ("SIG Lite Questionnaire", "sig_lite_assessment"),
    ("High-Risk Findings Fixed", "high_risk_findings_fixed"),
    ("Remediation Within 60 Days", "remediation_within_60_days"),
    ("MFA Required For", "mfa_required_for"),
    ("Remote Access", "remote_access"),
    ("Account Lockout", "account_lockout"),
    ("Dedicated Email Security", "dedicated_email_security"),
    ("Payment Request Verification", "payment_request_verification"),
    ("Dual Authorization", "dual_authorization"),
    ("Data Encryption", "data_encryption"),
    ("Backup Frequency", "backup_frequency"),
    ("Backup Restore Test Frequency", "backup_restore_test_frequency"),
    ("Security Updates Within 60 Days", "security_updates_within_60_days"),
    ("Third-Party App Approval", "third_party_app_approval"),
    ("Endpoint Detection", "endpoint_detection"),
    ("Cybersecurity Training Frequency", "cybersecurity_training_frequency"),
    ("Vendor Access Controls", "vendor_access_controls"),
    ("Incident Response Plan", "incident_response_plan"),
)

COMPANY_FEATURE_KEYS = tuple(key for _, key in COMPANY_FEATURE_COLUMNS)

# Kept with the company but not model inputs: they tell the enrichment steps
# where to look (docs/standard_enrichment_flow.md).
LOOKUP_FEATURE_KEYS = (
    "wikipedia_title",  # the company's own article, linked from the starting point (C0 input)
    "wikidata_id",      # the Wikidata item used for the tags (C0)
    "company_type",     # public / private / nonprofit / government (C0)
    "sec_cik",          # CIK recorded on Wikidata, used by the SEC step when the name does not match
    "ein",              # IRS employer id, used by the Form 990 step
)
NUMERIC_FEATURE_KEYS = {
    "revenue",
    "revenue_fy_minus_1",
    "revenue_fy_minus_2",
    "employees",
    "incidents_past_6_months",
    "pci_records",
    "phi_records",
    "pii_records",
    "records_stored_total",
}
