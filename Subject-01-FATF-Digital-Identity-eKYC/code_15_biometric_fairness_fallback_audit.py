# Topic: Biometric Fairness & Non-Exclusion Fallback Audit
# Keywords/Synonyms: FATF Digital ID, CDD, KYC, NIST SP 800-63-4, eIDAS 2.0
# Cloud, Pillar & Subject: AWS | Pillar-08-CDD-KYC | Subject-01-FATF-Digital-ID
# Linked Notes: Subject-01 -> Notes [4, 5]

import os, boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.environ.get("EXPECTED_ACCOUNT_ID", "123456789012")
AWS_REGION = os.environ.get("AWS_REGION", "us-east-1")
CREATED_RESOURCES = []
LEAST_PRIVILEGE_POLICY = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": ["ssm:PutParameter", "ssm:DeleteParameter"], "Resource": "arn:aws:ssm:*:*:parameter/fatf/*"}]}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts", region_name=AWS_REGION)
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Rogue account blocked")
    return EXPECTED_ACCOUNT_ID

def audit_biometric_fallback(**kwargs):
    verify_account_lock()
    locals().update(kwargs)
    if biometric_failed and not alternative_path_available:
        raise ValueError("FATF Digital ID Policy Violation Blocked")
    return {"status": "VERIFIED", "control": "Biometric Fairness & Non-Exclusion Fallback Audit"}

def cleanup_resources():
    CREATED_RESOURCES.clear()
    return True
