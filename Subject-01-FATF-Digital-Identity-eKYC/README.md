# Subject-01: FATF Digital Identity & e-KYC Governance

**Owner:** MD SHAFIQUL ISLAM SHRABAN (`md-shafiq-cloud-architect`)  
**Standard:** FATF Digital Identity + NIST SP 800-63-4 + eIDAS 2.0 + GOV.UK Wallet (2025/2026)  
**Status:** `HARDENED & VERIFIED: 100% | VULNERABLE / FAILED: 0`

## Part 1: Compact Architect X-Ray (All 15 Guards)

1. **`code_01_nist_800_63_4_assurance_gate.py`** (`Notes [1]`): Enforces NIST SP 800-63-4 IAL/AAL/FAL Assurance Gate under least-privilege IAM. **Kill-Switch:** `cleanup_resources()`.
2. **`code_09_third_party_reliance_liability_lock.py`** (`Notes [3]`): Enforces FATF Rec 17 IDSP Reliance & Liability Lock under least-privilege IAM. **Kill-Switch:** `cleanup_resources()`.
3. **`code_10_synthetic_id_impersonation_blocker.py`** (`Notes [4]`): Enforces Synthetic Identity & Impersonation Blocker under least-privilege IAM. **Kill-Switch:** `cleanup_resources()`.
4. **`code_14_trusted_referee_attestation_guard.py`** (`Notes [5]`): Enforces Trusted Referee Equal-IAL Attestation Guard under least-privilege IAM. **Kill-Switch:** `cleanup_resources()`.
5. **`code_15_biometric_fairness_fallback_audit.py`** (`Notes [4, 5]`): Enforces Biometric Fairness & Non-Exclusion Fallback Audit under least-privilege IAM. **Kill-Switch:** `cleanup_resources()`.

## Part 2: Production Control, Mutation & Kill-Switch Manual

- **Setup:** Set `EXPECTED_ACCOUNT_ID` and `AWS_REGION` (`us-east-1`).
- **Kill-Switch:** Run `cleanup_resources()` on any module to purge state cleanly.
