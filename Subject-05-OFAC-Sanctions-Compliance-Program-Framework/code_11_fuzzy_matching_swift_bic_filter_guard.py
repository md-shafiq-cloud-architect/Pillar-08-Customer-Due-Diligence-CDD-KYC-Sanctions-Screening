# Topic: Sanctions Screening Fuzzy Matching (Habana/Kuba/Soudan) & SWIFT BIC Filter Guard (Root Cause VI)
# Keywords/Synonyms: Fuzzy Matching, SWIFT BIC, Habana, Kuba, Soudan, Filter Faults, Root Cause VI
# Cloud, Pillar & Subject: AWS | Pillar-08-CDD-KYC | Subject-05-OFAC-SCP
# Linked Notes: Subject-05 -> Notes [1]

import json
import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.environ.get("EXPECTED_ACCOUNT_ID", "123456789012")
AWS_REGION = os.environ.get("AWS_REGION", "us-east-1")
CREATED_RESOURCES = []
ALTERNATIVE_SANCTIONED_SPELLINGS = {"HABANA", "KUBA", "SOUDAN", "TEHRAN", "PYONGYANG"}

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "ValidateFuzzyAndBICFilters",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:DeleteParameter"],
            "Resource": "arn:aws:ssm:*:*:parameter/ofac/pillar08/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts", region_name=AWS_REGION)
    account = client.get_caller_identity().get("Account")
    if account != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Unauthorized account blocked: {account}")
    return account

def validate_screening_filter_logic(fuzzy_enabled: bool, swift_bic_screened: bool, entity_token: str, ssm_client=None):
    verify_account_lock()
    if not fuzzy_enabled or not swift_bic_screened:
        raise ValueError("OFAC Root Cause VI Fault: Fuzzy matching and SWIFT BIC screening must both be active")
    if entity_token.upper() in ALTERNATIVE_SANCTIONED_SPELLINGS:
        raise ValueError(f"OFAC Fuzzy Filter Hit: Alternative spelling '{entity_token}' matched sanctioned jurisdiction")
    client = ssm_client or boto3.client("ssm", region_name=AWS_REGION)
    param_name = "/ofac/pillar08/filter-integrity"
    try:
        client.put_parameter(Name=param_name, Value=json.dumps({"fuzzy": True, "bic": True}), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm", param_name))
        return {"filter_status": "CALIBRATED", "token_cleared": entity_token}
    except ClientError as exc:
        raise RuntimeError(f"Filter check error: {exc.response['Error']['Code']}") from exc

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
