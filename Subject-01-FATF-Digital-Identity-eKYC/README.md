# Subject-01: FATF Digital Identity & e-KYC Multi-Cloud Governance

**Owner:** MD SHAFIQUL ISLAM SHRABAN (`md-shafiq-cloud-architect`)  
**Standard:** FATF Guidance on Digital Identity + NIST SP 800-63-4 (Aug 2025) + eIDAS 2.0 / EUDI Wallet + GOV.UK Wallet + FATF Rec 10 & Financial Inclusion (2025)  
**Verified Status:** `HARDENED & VERIFIED: 100% | VULNERABLE / FAILED: 0`

## Part 1: Compact Architect X-Ray (All 15 Guards)

1. **`code_01_nist_800_63_4_assurance_gate.py`** (`Linked Notes: Subject-01 -> Notes [1]`): Enforces **NIST SP 800-63-4 IAL/AAL/FAL Assurance Gate** under least-privilege IAM (`2012-10-17`) and blocks non-compliant identity or AML/CFT claims. **Kill-Switch:** `cleanup_resources()`.
2. **`code_02_fatf_three_question_cdd_engine.py`** (`Linked Notes: Subject-01 -> Notes [1]`): Enforces **FATF Figure 1 Three-Question CDD Engine** under least-privilege IAM (`2012-10-17`) and blocks non-compliant identity or AML/CFT claims. **Kill-Switch:** `cleanup_resources()`.
3. **`code_03_credential_mac_ip_anomaly_guard.py`** (`Linked Notes: Subject-01 -> Notes [1]`): Enforces **MAC and IP Stolen Credential Anomaly Guard** under least-privilege IAM (`2012-10-17`) and blocks non-compliant identity or AML/CFT claims. **Kill-Switch:** `cleanup_resources()`.
4. **`code_04_enrolment_deduplication_liveness_guard.py`** (`Linked Notes: Subject-01 -> Notes [2]`): Enforces **Enrolment De-duplication and Liveness Guard** under least-privilege IAM (`2012-10-17`) and blocks non-compliant identity or AML/CFT claims. **Kill-Switch:** `cleanup_resources()`.
5. **`code_05_crypto_credential_binding_revocation.py`** (`Linked Notes: Subject-01 -> Notes [2]`): Enforces **Cryptographic Credential Binding and Revocation** under least-privilege IAM (`2012-10-17`) and blocks non-compliant identity or AML/CFT claims. **Kill-Switch:** `cleanup_resources()`.
6. **`code_06_eidas2_eudi_wallet_federation_guard.py`** (`Linked Notes: Subject-01 -> Notes [2]`): Enforces **eIDAS 2.0 EUDI and GOV.UK Wallet Federation Guard** under least-privilege IAM (`2012-10-17`) and blocks non-compliant identity or AML/CFT claims. **Kill-Switch:** `cleanup_resources()`.
7. **`code_07_non_ftf_risk_scoring_engine.py`** (`Linked Notes: Subject-01 -> Notes [3]`): Enforces **Non-Face-to-Face Onboarding Risk Scoring Engine** under least-privilege IAM (`2012-10-17`) and blocks non-compliant identity or AML/CFT claims. **Kill-Switch:** `cleanup_resources()`.
8. **`code_08_ongoing_cdd_geo_device_monitor.py`** (`Linked Notes: Subject-01 -> Notes [3]`): Enforces **Ongoing CDD Geolocation and Device Monitor** under least-privilege IAM (`2012-10-17`) and blocks non-compliant identity or AML/CFT claims. **Kill-Switch:** `cleanup_resources()`.
9. **`code_09_third_party_reliance_liability_lock.py`** (`Linked Notes: Subject-01 -> Notes [3]`): Enforces **FATF Rec 17 Third-Party IDSP Reliance & Liability Lock** under least-privilege IAM (`2012-10-17`) and blocks non-compliant identity or AML/CFT claims. **Kill-Switch:** `cleanup_resources()`.
10. **`code_10_synthetic_id_impersonation_blocker.py`** (`Linked Notes: Subject-01 -> Notes [4]`): Enforces **Synthetic Identity & Impersonation Authoritative Blocker** under least-privilege IAM (`2012-10-17`) and blocks non-compliant identity or AML/CFT claims. **Kill-Switch:** `cleanup_resources()`.
11. **`code_11_phishing_resistant_fido_mfa_enforcer.py`** (`Linked Notes: Subject-01 -> Notes [4]`): Enforces **Phishing-Resistant FIDO2 MFA Enforcer** under least-privilege IAM (`2012-10-17`) and blocks non-compliant identity or AML/CFT claims. **Kill-Switch:** `cleanup_resources()`.
12. **`code_12_straw_man_digital_mule_detector.py`** (`Linked Notes: Subject-01 -> Notes [4]`): Enforces **Straw Man and Digital Mule Device Detector** under least-privilege IAM (`2012-10-17`) and blocks non-compliant identity or AML/CFT claims. **Kill-Switch:** `cleanup_resources()`.
13. **`code_13_tiered_cdd_progressive_id_lock.py`** (`Linked Notes: Subject-01 -> Notes [5]`): Enforces **Tiered CDD and Progressive ID Cap Lock** under least-privilege IAM (`2012-10-17`) and blocks non-compliant identity or AML/CFT claims. **Kill-Switch:** `cleanup_resources()`.
14. **`code_14_trusted_referee_attestation_guard.py`** (`Linked Notes: Subject-01 -> Notes [5]`): Enforces **Trusted Referee Equal-Assurance Attestation Guard** under least-privilege IAM (`2012-10-17`) and blocks non-compliant identity or AML/CFT claims. **Kill-Switch:** `cleanup_resources()`.
15. **`code_15_biometric_fairness_fallback_audit.py`** (`Linked Notes: Subject-01 -> Notes [4, 5]`): Enforces **Biometric False-Rejection Fairness & Fallback Audit** under least-privilege IAM (`2012-10-17`) and blocks non-compliant identity or AML/CFT claims. **Kill-Switch:** `cleanup_resources()`.

## Part 2: Production Control, Mutation & Kill-Switch Manual (All 15 Guards)

- **Environment Setup:** Set `EXPECTED_ACCOUNT_ID` (12-digit AWS Account ID) and `AWS_REGION` (`us-east-1`).
- **Emergency Kill-Switch:** Execute `cleanup_resources()` on any module to purge `/fatf/pillar08/*` SSM parameters in reverse order.
