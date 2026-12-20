# Pillar-08 Master Security Guard Index

| Subject | Code File | Linked Notes | Primary Security Control |
| :--- | :--- | :--- | :--- |
| Subject-01-FATF-Digital-Identity-eKYC | `code_01_nist_800_63_4_assurance_gate.py` | `[1]` | NIST SP 800-63-4 IAL/AAL/FAL Assurance Gate |
| Subject-01-FATF-Digital-Identity-eKYC | `code_02_fatf_three_question_cdd_engine.py` | `[1]` | FATF Figure 1 Three-Question CDD Engine |
| Subject-01-FATF-Digital-Identity-eKYC | `code_03_credential_mac_ip_anomaly_guard.py` | `[1]` | MAC and IP Stolen Credential Anomaly Guard |
| Subject-01-FATF-Digital-Identity-eKYC | `code_04_enrolment_deduplication_liveness_guard.py` | `[2]` | Enrolment De-duplication and Liveness Guard |
| Subject-01-FATF-Digital-Identity-eKYC | `code_05_crypto_credential_binding_revocation.py` | `[2]` | Cryptographic Credential Binding and Revocation |
| Subject-01-FATF-Digital-Identity-eKYC | `code_06_eidas2_eudi_wallet_federation_guard.py` | `[2]` | eIDAS 2.0 EUDI and GOV.UK Wallet Federation Guard |
| Subject-01-FATF-Digital-Identity-eKYC | `code_07_non_ftf_risk_scoring_engine.py` | `[3]` | Non-Face-to-Face Onboarding Risk Scoring Engine |
| Subject-01-FATF-Digital-Identity-eKYC | `code_08_ongoing_cdd_geo_device_monitor.py` | `[3]` | Ongoing CDD Geolocation and Device Monitor |
| Subject-01-FATF-Digital-Identity-eKYC | `code_09_third_party_reliance_liability_lock.py` | `[3]` | FATF Rec 17 Third-Party IDSP Reliance & Liability Lock |
| Subject-01-FATF-Digital-Identity-eKYC | `code_10_synthetic_id_impersonation_blocker.py` | `[4]` | Synthetic Identity & Impersonation Authoritative Blocker |
| Subject-01-FATF-Digital-Identity-eKYC | `code_11_phishing_resistant_fido_mfa_enforcer.py` | `[4]` | Phishing-Resistant FIDO2 MFA Enforcer |
| Subject-01-FATF-Digital-Identity-eKYC | `code_12_straw_man_digital_mule_detector.py` | `[4]` | Straw Man and Digital Mule Device Detector |
| Subject-01-FATF-Digital-Identity-eKYC | `code_13_tiered_cdd_progressive_id_lock.py` | `[5]` | Tiered CDD and Progressive ID Cap Lock |
| Subject-01-FATF-Digital-Identity-eKYC | `code_14_trusted_referee_attestation_guard.py` | `[5]` | Trusted Referee Equal-Assurance Attestation Guard |
| Subject-01-FATF-Digital-Identity-eKYC | `code_15_biometric_fairness_fallback_audit.py` | `[4, 5]` | Biometric False-Rejection Fairness & Fallback Audit |
| Subject-02-FATF-Politically-Exposed-Persons-PEPs | `code_01_pep_anti_derisking_account_guard.py` | `[1]` | Anti-De-Risking Guard Preventing Blanket PEP Account Closure (FATF Rec 12 & Feb 2025) |
| Subject-02-FATF-Politically-Exposed-Persons-PEPs | `code_02_pep_category_classifier_engine.py` | `[1]` | Foreign, Domestic, and International Organisation PEP Classification Engine |
| Subject-02-FATF-Politically-Exposed-Persons-PEPs | `code_03_beneficial_owner_insurance_pep_gate.py` | `[1, 2]` | Beneficial Owner and Life Insurance Beneficiary Pre-Payout PEP Gate |
| Subject-02-FATF-Politically-Exposed-Persons-PEPs | `code_04_foreign_vs_domestic_edd_router.py` | `[1]` | Mandatory Foreign PEP EDD vs Risk-Based Domestic/IO PEP Due Diligence Router |
| Subject-02-FATF-Politically-Exposed-Persons-PEPs | `code_05_prominent_public_function_scorer.py` | `[1]` | Prominent Public Function Authority and Procurement Control Scorer |
| Subject-02-FATF-Politically-Exposed-Persons-PEPs | `code_06_pep_cooling_off_influence_guard.py` | `[2]` | Former PEP Cooling-Off Period (EU AMLR 18m / BFIU 12m) & Influence Guard |
| Subject-02-FATF-Politically-Exposed-Persons-PEPs | `code_07_pep_family_close_associate_linker.py` | `[1, 2]` | PEP Family Members and Close Associates Inherited Risk Linker |
| Subject-02-FATF-Politically-Exposed-Persons-PEPs | `code_08_pep_multi_source_transliteration_guard.py` | `[2]` | Multi-Source PEP Screening & Transliteration Spelling Anomaly Guard |
| Subject-02-FATF-Politically-Exposed-Persons-PEPs | `code_09_senior_mgmt_sow_sof_validator.py` | `[2]` | Senior Management Approval and Source of Wealth/Funds Evidence Validator |
| Subject-02-FATF-Politically-Exposed-Persons-PEPs | `code_10_pep_bank_ownership_capture_lock.py` | `[2]` | PEP Bank Ownership Capture Prevention & STR Non-Retaliation Lock |
| Subject-02-FATF-Politically-Exposed-Persons-PEPs | `code_11_rec18_internal_audit_training_lock.py` | `[3]` | FATF Rec 18 Internal Controls, Staff PEP Training & Independent Audit Lock |
| Subject-02-FATF-Politically-Exposed-Persons-PEPs | `code_12_diplomatic_immunity_str_override.py` | `[3]` | Diplomatic & Head of State Immunity STR Filing Override Guard |
| Subject-02-FATF-Politically-Exposed-Persons-PEPs | `code_13_anti_discrimination_pep_compliance.py` | `[3]` | Anti-Discrimination Law Alignment & Function-Based PEP Screening Guard |
| Subject-02-FATF-Politically-Exposed-Persons-PEPs | `code_14_pep_shell_company_redflag_detector.py` | `[1, 3]` | Annex 1 & Rec 24 Shell Company, Salary Mismatch & Rounded Transaction Detector |
| Subject-02-FATF-Politically-Exposed-Persons-PEPs | `code_15_pep_high_risk_sector_country_gate.py` | `[2, 3]` | Annex 1 High-Risk Sector (Defense/Extractive/Casino) & Non-UNCAC Country Gate |
| Subject-03-FinCEN-CDD-Rule-Beneficial-Ownership-FIN-2018-G001 | `code_01_bo_25_percent_control_prong_gate.py` | `[1]` | 25% Ownership Prong and Mandatory Control Prong Verification Gate (31 CFR 1010.230) |
| Subject-03-FinCEN-CDD-Rule-Beneficial-Ownership-FIN-2018-G001 | `code_02_multi_tier_indirect_ownership_calculator.py` | `[1]` | Multi-Tier Indirect Corporate Beneficial Ownership Calculator (FinCEN Q3 Math) |
| Subject-03-FinCEN-CDD-Rule-Beneficial-Ownership-FIN-2018-G001 | `code_03_cip_photocopy_us_ssn_validator.py` | `[1]` | Representative Certification, CIP Photocopy & U.S. Person SSN-Only Guard (Nov 2026) |
| Subject-03-FinCEN-CDD-Rule-Beneficial-Ownership-FIN-2018-G001 | `code_04_bo_five_year_retention_lock.py` | `[1]` | Five-Year Post-Closure Beneficial Ownership Record Retention Lock (31 CFR 1010.230(i)(2)) |
| Subject-03-FinCEN-CDD-Rule-Beneficial-Ownership-FIN-2018-G001 | `code_05_fin_2026_r001_multi_account_relief.py` | `[1]` | FinCEN FIN-2026-R001 Exceptive Relief for Subsequent Legal Entity Accounts |
| Subject-03-FinCEN-CDD-Rule-Beneficial-Ownership-FIN-2018-G001 | `code_06_existing_account_risk_trigger_monitor.py` | `[1]` | Pre-May 2018 Account & Event-Driven Risk-Trigger BO Update Monitor (Q13-Q17) |
| Subject-03-FinCEN-CDD-Rule-Beneficial-Ownership-FIN-2018-G001 | `code_07_pooled_investment_control_only_gate.py` | `[1]` | Pooled Investment Vehicle Control-Prong-Only Exemption Gate (FinCEN Q18) |
| Subject-03-FinCEN-CDD-Rule-Beneficial-Ownership-FIN-2018-G001 | `code_08_cta_boi_aug_2026_bank_cdd_lock.py` | `[1]` | August 2026 BOI Final Rule vs Mandatory Bank 31 CFR 1010.230 CDD Lock |
| Subject-03-FinCEN-CDD-Rule-Beneficial-Ownership-FIN-2018-G001 | `code_09_trust_co_trustee_entity_resolver.py` | `[2]` | Multi-Trustee and Legal Entity Trustee Beneficial Ownership Resolver (FinCEN Q19-Q20) |
| Subject-03-FinCEN-CDD-Rule-Beneficial-Ownership-FIN-2018-G001 | `code_10_sole_prop_nonprofit_exclusion_guard.py` | `[2]` | Sole Proprietorship Exclusion & Non-Profit Control-Prong-Only Guard (FinCEN Q21-Q23) |
| Subject-03-FinCEN-CDD-Rule-Beneficial-Ownership-FIN-2018-G001 | `code_11_us_vs_foreign_exchange_soe_gate.py` | `[2]` | U.S. Public Exchange Exemption vs Foreign Exchange & Commercial SOE Gate (Q24-Q28) |
| Subject-03-FinCEN-CDD-Rule-Beneficial-Ownership-FIN-2018-G001 | `code_12_retail_credit_50k_cap_guard.py` | `[2]` | Point-of-Sale Private Label Retail Credit $50,000 Exemption Guard (FinCEN Q29) |
| Subject-03-FinCEN-CDD-Rule-Beneficial-Ownership-FIN-2018-G001 | `code_13_equipment_finance_lease_exemption.py` | `[2]` | Equipment Finance & Leasing Direct-Vendor Zero-Cash-Refund Exemption (Q30-Q31) |
| Subject-03-FinCEN-CDD-Rule-Beneficial-Ownership-FIN-2018-G001 | `code_14_ctr_independent_business_aggregation.py` | `[2]` | Independent Multi-Business CTR Non-Aggregation & Part 1 Beneficiary Filter (Q32-Q33) |
| Subject-03-FinCEN-CDD-Rule-Beneficial-Ownership-FIN-2018-G001 | `code_15_customer_risk_profile_baseline_lock.py` | `[2]` | Customer Relationship Nature & Purpose Risk Profile Baseline Lock (FinCEN Q34-Q37) |
| Subject-04-FFIEC-BSA-AML-Customer-Identification-Program-CIP | `code_01_board_approved_written_cip_lock.py` | `[1]` | Board-Approved Written CIP & Formal Banking Account Scope Lock (31 CFR 1020.220) |
| Subject-04-FFIEC-BSA-AML-Customer-Identification-Program-CIP | `code_02_cip_account_scope_exemption_filter.py` | `[1]` | FFIEC CIP Account Definition & Regulatory Exemption Filter (ERISA / Public Entities) |
| Subject-04-FFIEC-BSA-AML-Customer-Identification-Program-CIP | `code_03_four_mandatory_cip_fields_gate.py` | `[1]` | Four Mandatory Pre-Opening CIP Customer Information Fields Gate (Name, DOB, Address, ID) |
| Subject-04-FFIEC-BSA-AML-Customer-Identification-Program-CIP | `code_04_tin_applied_for_and_2025_third_party_tin.py` | `[1]` | Applied-For TIN Exception & July 2025 All-Account Third-Party TIN Exemption Order |
| Subject-04-FFIEC-BSA-AML-Customer-Identification-Program-CIP | `code_05_non_us_person_passport_id_validator.py` | `[1]` | Non-U.S. Person Passport, Alien Registration & Government Photo ID Validator |
| Subject-04-FFIEC-BSA-AML-Customer-Identification-Program-CIP | `code_06_documentary_photo_id_verifier.py` | `[1]` | Documentary Identity Verification (Unexpired Gov Photo ID & Incorporation Docs) |
| Subject-04-FFIEC-BSA-AML-Customer-Identification-Program-CIP | `code_07_non_documentary_cip_corroboration.py` | `[1]` | Non-Documentary CIP Identity Corroboration (Credit Bureau, Public DB, FI Reference) |
| Subject-04-FFIEC-BSA-AML-Customer-Identification-Program-CIP | `code_08_high_risk_additional_cip_verification.py` | `[1]` | Additional Verification Procedures for High-Risk & Non-Face-to-Face Customers |
| Subject-04-FFIEC-BSA-AML-Customer-Identification-Program-CIP | `code_09_lack_of_verification_sar_escalation.py` | `[1]` | Lack of Identity Verification Account Restriction, Closure & SAR Escalation Gate |
| Subject-04-FFIEC-BSA-AML-Customer-Identification-Program-CIP | `code_10_cip_five_year_recordkeeping_lock.py` | `[1]` | Five-Year Post-Closure CIP Information & Verification Method Recordkeeping Lock |
| Subject-04-FFIEC-BSA-AML-Customer-Identification-Program-CIP | `code_11_gov_list_ofac_314a_screening_gate.py` | `[1]` | Government List Comparison, OFAC & FinCEN Section 314(a) Screening Gate |
| Subject-04-FFIEC-BSA-AML-Customer-Identification-Program-CIP | `code_12_adequate_pre_opening_customer_notice.py` | `[1]` | Adequate Pre-Opening Customer CIP Disclosure Notice Gate (31 CFR 1020.220(a)(5)) |
| Subject-04-FFIEC-BSA-AML-Customer-Identification-Program-CIP | `code_13_inter_fi_cip_reliance_contract_lock.py` | `[1]` | Reliance on Another Federal Regulated Financial Institution for CIP Performance |
| Subject-04-FFIEC-BSA-AML-Customer-Identification-Program-CIP | `code_14_insurance_premium_finance_exemption.py` | `[1]` | Property & Casualty Insurance Premium Finance Loan CIP Exemption (FinCEN Oct 5, 2020 Order) |
| Subject-04-FFIEC-BSA-AML-Customer-Identification-Program-CIP | `code_15_cip_examiner_10_step_audit_engine.py` | `[1]` | FFIEC Examiner 10-Step CIP Testing & Sample Account Audit Engine (Pages 9-12) |
| Subject-05-OFAC-Sanctions-Compliance-Program-Framework | `code_01_ofac_scp_mitigation_factor_engine.py` | `[1]` | OFAC Economic Sanctions Enforcement Mitigation Engine (General Factors E & F) |
| Subject-05-OFAC-Sanctions-Compliance-Program-Framework | `code_02_management_commitment_compliance_culture.py` | `[1]` | OFAC SCP Pillar 1 Management Commitment, Sanctions Officer & Culture of Compliance |
| Subject-05-OFAC-Sanctions-Compliance-Program-Framework | `code_03_ofac_risk_matrix_ma_due_diligence.py` | `[1]` | OFAC Risk Matrices Onboarding & Pre/Post M&A Sanctions Due Diligence Engine |
| Subject-05-OFAC-Sanctions-Compliance-Program-Framework | `code_04_sls_sdn_ssi_daily_sync_interdict.py` | `[1]` | OFAC Sanctions List Service (SLS) Daily SDN/SSI Sync & Transaction Interdiction |
| Subject-05-OFAC-Sanctions-Compliance-Program-Framework | `code_05_ip_geolocation_sanctions_blocker.py` | `[1]` | Comprehensive OFAC Embargoed Jurisdiction IP Geolocation Real-Time Blocker |
| Subject-05-OFAC-Sanctions-Compliance-Program-Framework | `code_06_ten_year_ofac_recordkeeping_lock.py` | `[1]` | Ten-Year OFAC Sanctions & Blocked Property Recordkeeping Lock (31 CFR 501.601 — May 2025) |
| Subject-05-OFAC-Sanctions-Compliance-Program-Framework | `code_07_independent_scp_audit_remediation.py` | `[1]` | OFAC SCP Pillar 4 Independent Testing, Auditing & Immediate Deficiency Remediation |
| Subject-05-OFAC-Sanctions-Compliance-Program-Framework | `code_08_annual_role_based_ofac_training_gate.py` | `[1]` | OFAC SCP Pillar 5 Annual Risk-Based Employee & Stakeholder Training Gate |
| Subject-05-OFAC-Sanctions-Compliance-Program-Framework | `code_09_foreign_subsidiary_facilitation_blocker.py` | `[1]` | Foreign Subsidiary Facilitation & U.S.-Origin Re-Export Blocker (Root Causes III & IV) |
| Subject-05-OFAC-Sanctions-Compliance-Program-Framework | `code_10_usd_swift_wire_stripping_detector.py` | `[1]` | U.S. Financial System Wire Stripping & Sanctioned Origin Masking Detector (Root Cause V) |
| Subject-05-OFAC-Sanctions-Compliance-Program-Framework | `code_11_fuzzy_matching_swift_bic_filter_guard.py` | `[1]` | Sanctions Screening Fuzzy Matching (Habana/Kuba/Soudan) & SWIFT BIC Filter Guard (Root Cause VI) |
| Subject-05-OFAC-Sanctions-Compliance-Program-Framework | `code_12_ofac_50_percent_aggregated_ownership.py` | `[1]` | OFAC 50 Percent Rule Aggregated SDN/Blocked Ownership Blocker (Root Cause VII) |
| Subject-05-OFAC-Sanctions-Compliance-Program-Framework | `code_13_centralized_scp_consistency_enforcer.py` | `[1]` | Centralized Global SCP Governance & Uniform Escalation Enforcer (Root Cause VIII) |
| Subject-05-OFAC-Sanctions-Compliance-Program-Framework | `code_14_non_standard_trade_shadow_fleet_guard.py` | `[1]` | Non-Standard Payment Practices, AIS Manipulation & Shadow Fleet Guard (Root Cause IX) |
| Subject-05-OFAC-Sanctions-Compliance-Program-Framework | `code_15_individual_officer_liability_attestation.py` | `[1]` | Individual Managerial & Employee Sanctions Liability Accountability Lock (Root Cause X) |
