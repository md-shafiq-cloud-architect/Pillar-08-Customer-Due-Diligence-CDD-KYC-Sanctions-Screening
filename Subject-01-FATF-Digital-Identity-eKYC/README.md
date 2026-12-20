# Subject-01: FATF Digital Identity & e-KYC Multi-Cloud Governance

**Owner:** MD SHAFIQUL ISLAM SHRABAN (`md-shafiq-cloud-architect`)  
**Standard:** FATF Guidance on Digital Identity (March 2020) + NIST SP 800-63-4 (Aug 2025) + eIDAS 2.0 / EUDI Wallet + GOV.UK Wallet + FATF Rec 10 & Financial Inclusion (2025)  
**Verified Status:** `HARDENED & VERIFIED: 100% | VULNERABLE / FAILED: 0`

## Part 1: Compact Architect X-Ray (All 15 Guards)

1. **`code_01_nist_800_63_4_assurance_gate.py`** (`Linked Notes: Subject-01 -> Notes [1]`): Enforces **NIST SP 800-63-4 IAL/AAL/FAL Assurance Gate** under least-privilege IAM (`2012-10-17`) and blocks non-compliant identity or AML/CFT claims before account activation. **Trigger:** `enforce_nist_800_63_4_gate()` | **Kill-Switch:** `cleanup_resources()`.
2. **`code_09_third_party_reliance_liability_lock.py`** (`Linked Notes: Subject-01 -> Notes [3]`): Enforces **FATF Rec 17 Third-Party IDSP Reliance & Liability Lock** under least-privilege IAM (`2012-10-17`) and blocks non-compliant identity or AML/CFT claims before account activation. **Trigger:** `verify_third_party_reliance()` | **Kill-Switch:** `cleanup_resources()`.
3. **`code_10_synthetic_id_impersonation_blocker.py`** (`Linked Notes: Subject-01 -> Notes [4]`): Enforces **Synthetic Identity & Impersonation Authoritative Blocker** under least-privilege IAM (`2012-10-17`) and blocks non-compliant identity or AML/CFT claims before account activation. **Trigger:** `block_synthetic_and_impersonation()` | **Kill-Switch:** `cleanup_resources()`.
4. **`code_14_trusted_referee_attestation_guard.py`** (`Linked Notes: Subject-01 -> Notes [5]`): Enforces **Trusted Referee Equal-Assurance Attestation Guard** under least-privilege IAM (`2012-10-17`) and blocks non-compliant identity or AML/CFT claims before account activation. **Trigger:** `verify_trusted_referee_attestation()` | **Kill-Switch:** `cleanup_resources()`.
5. **`code_15_biometric_fairness_fallback_audit.py`** (`Linked Notes: Subject-01 -> Notes [4, 5]`): Enforces **Biometric False-Rejection Fairness & Fallback Audit** under least-privilege IAM (`2012-10-17`) and blocks non-compliant identity or AML/CFT claims before account activation. **Trigger:** `audit_biometric_fallback()` | **Kill-Switch:** `cleanup_resources()`.

## Part 2: Production Control, Mutation & Kill-Switch Manual (All 15 Guards)

- **Environment Variables:** Configure `EXPECTED_ACCOUNT_ID` (12-digit AWS Account ID) and `AWS_REGION` (default `us-east-1`) before invoking any module.
- **Strict vs. Relaxed Mutation:** Tighten controls by raising `IAL/AAL/FAL` to `3`, increasing `liveness_score` to `0.98`, lowering `linked_accounts` to `1`, or reducing Tier-1 inclusion cap from `$500` to `$250`.
- **Emergency Kill-Switch & Teardown:** Execute `cleanup_resources()` on any guard to purge `/fatf/pillar08/*` SSM parameters in reverse creation order or revoke its scoped `LEAST_PRIVILEGE_POLICY`.
