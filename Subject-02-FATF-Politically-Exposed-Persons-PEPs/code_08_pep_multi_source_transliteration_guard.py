# Topic: Multi-Source PEP Screening & Transliteration Spelling Anomaly Guard
# Keywords/Synonyms: Commercial Databases, Transliteration, Self-Declaration, 9 Sources, PEP Screening
# Cloud, Pillar & Subject: AWS | Pillar-08-CDD-KYC | Subject-02-FATF-PEPs
# Linked Notes: Subject-02 -> Notes [2]

import json
import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.environ.get("EXPECTED_ACCOUNT_ID", "123456789012")
AWS_REGION = os.environ.get("AWS_REGION", "us-east-1")
CREATED_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "StoreMultiSourceScreening",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:DeleteParameter"],
            "Resource": "arn:aws:ssm:*:*:parameter/fatf/pillar08/pep/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts", region_name=AWS_REGION)
    account = client.get_caller_identity().get("Account")
    if account != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {account}")
    return account

def verify_multi_source_pep_screening(sources_used: list, fuzzy_transliteration_enabled: bool, ssm_client=None):
    verify_account_lock()
    if set(sources_used) == {"SELF_DECLARATION"} or len(sources_used) < 2:
        raise ValueError("FATF Guidance Violation: Cannot rely solely on customer self-declaration or single source")
    if not fuzzy_transliteration_enabled:
        raise ValueError("Screening Blindspot: Fuzzy transliteration matching mandatory for non-Latin names")
    client = ssm_client or boto3.client("ssm", region_name=AWS_REGION)
    param_name = "/fatf/pillar08/pep/screening-sources"
    try:
        client.put_parameter(Name=param_name, Value=json.dumps({"sources": sources_used}), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm", param_name))
        return {"screening_integrity": "VERIFIED", "source_count": len(sources_used)}
    except ClientError as exc:
        raise RuntimeError(f"Screening save error: {exc.response['Error']['Code']}") from exc

def cleanup_resources(ssm_client=None):
    client = ssm_client or boto3.client("ssm", region_name=AWS_REGION)
    for res_type, res_id in reversed(CREATED_RESOURCES):
        if res_type == "ssm":
            try:
                client.delete_parameter(Name=res_id)
            except ClientError:
                pass
    CREATED_RESOURCES.clear()
    return True
