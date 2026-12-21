![Hardened](https://img.shields.io/badge/HARDENED_%26_VERIFIED-100%25-brightgreen?style=for-the-badge) ![Failed](https://img.shields.io/badge/VULNERABLE_%2F_FAILED-0-success?style=for-the-badge) ![Guards](https://img.shields.io/badge/1419_GUARDS-VERIFIED-blue?style=for-the-badge) ![Watchdog](https://img.shields.io/badge/WATCHDOG_BOT_v4.0-ACTIVE-critical?style=for-the-badge)

---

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

## Part 2: Detailed Production Control, Mutation & Kill-Switch Manual (All 15 Guards)

* **Global Environment Variables:** Set `EXPECTED_ACCOUNT_ID` (12-digit AWS Account ID) and `AWS_REGION` (default `us-east-1`) before invoking any module.

| Code File | 1. Activation Input | 2. Strict vs. Relaxed Mutation | 3. Live Run Trigger | 4. Emergency Kill-Switch |
| :--- | :--- | :--- | :--- | :--- |
| `code_01_nist_800_63_4_assurance_gate.py` | `ial, aal, fal` (int) | Strict: `>=3` \| Relaxed: `>=2` | `enforce_nist_800_63_4_gate()` | `cleanup_resources()` + delete `/fatf/pillar08/*` |
| `code_02_fatf_three_question_cdd_engine.py` | `gov_authorized, assurance_known, risk_appropriate` | Strict: all `True` \| Relaxed: private ID if assurance known | `evaluate_fatf_three_questions()` | `cleanup_resources()` + revoke SSM write |
| `code_03_credential_mac_ip_anomaly_guard.py` | `ip_addr, mac_addr, allowed_cidr` | Strict: `/32` IP \| Relaxed: `/24` corporate CIDR | `validate_device_network_binding()` | `cleanup_resources()` + delete EC2 SG |
| `code_04_enrolment_deduplication_liveness_guard.py` | `entity_type, liveness_score, biometric_seed` | Strict: `liveness >= 0.98` \| Relaxed: `>= 0.95` | `verify_enrolment_liveness_and_dedup()` | `cleanup_resources()` + clear hash set |
| `code_05_crypto_credential_binding_revocation.py` | `credential_type, public_key_pem, compromised` | Strict: `PKI_SMARTCARD` only \| Relaxed: `FIDO_PASSKEY` | `bind_and_manage_credential()` | Pass `compromised=True` for instant purge |
| `code_06_eidas2_eudi_wallet_federation_guard.py` | `framework, eidas_loa` | Strict: `HIGH` LoA \| Relaxed: `SUBSTANTIAL` LoA | `validate_wallet_federation()` | `cleanup_resources()` + revoke federation SSM |
| `code_07_non_ftf_risk_scoring_engine.py` | `reliable_independent_id, assurance_tier` | Strict: Tier `3` (`LOWER_RISK`) \| Relaxed: Tier `2` | `classify_non_ftf_onboarding()` | `cleanup_resources()` + block remote flag |
| `code_08_ongoing_cdd_geo_device_monitor.py` | `country_code, device_id, linked_accounts` | Strict: `linked_accounts <= 1` \| Relaxed: `<= 2` | `monitor_ongoing_cdd_telemetry()` | `cleanup_resources()` + freeze device session |
| `code_09_third_party_reliance_liability_lock.py` | `idsp_regulated, instant_cdd_access, bank_retains_liability` | Strict: Regulated + instant API \| Relaxed: N/A (Mandatory) | `verify_third_party_reliance()` | `cleanup_resources()` + suspend IDSP trust |
| `code_10_synthetic_id_impersonation_blocker.py` | `gov_registry_match, biometric_match, credit_file_age_days` | Strict: `age >= 90` days \| Relaxed: `>= 30` days | `block_synthetic_and_impersonation()` | `cleanup_resources()` + quarantine profile |
| `code_11_phishing_resistant_fido_mfa_enforcer.py` | `auth_method, origin_bound` | Strict: `PKI_HARDWARE_TOKEN` \| Relaxed: `FIDO2_WEBAUTHN` | `enforce_phishing_resistant_mfa()` | `cleanup_resources()` + revoke session token |
| `code_12_straw_man_digital_mule_detector.py` | `enrolment_device_id, active_device_id, minutes_since_enrol` | Strict: `4320` mins (72h) \| Relaxed: `1440` mins (24h) | `detect_straw_man_mule()` | `cleanup_resources()` + lock mule account |
| `code_13_tiered_cdd_progressive_id_lock.py` | `ial_level, aal_level, tx_amount_usd, verified_history_months` | Strict: `$250` cap, `12m` \| Relaxed: `$500` cap, `6m` | `evaluate_tiered_progressive_cdd()` | `cleanup_resources()` + cap account to $0 |
| `code_14_trusted_referee_attestation_guard.py` | `referee_role, referee_ial, target_applicant_ial` | Strict: `JUDGE`/`OFFICIAL` only \| Relaxed: all 5 roles | `verify_trusted_referee_attestation()` | `cleanup_resources()` + void attestation |
| `code_15_biometric_fairness_fallback_audit.py` | `biometric_failed, alternative_path_available, fallback_assurance_met` | Strict: dual-officer signoff \| Relaxed: automated fallback | `audit_biometric_fallback()` | `cleanup_resources()` + route to manual desk |
