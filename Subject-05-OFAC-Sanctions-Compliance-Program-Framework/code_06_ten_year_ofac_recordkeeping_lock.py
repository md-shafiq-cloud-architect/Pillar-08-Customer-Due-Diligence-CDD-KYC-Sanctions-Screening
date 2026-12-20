# Topic: Ten-Year OFAC Sanctions & Blocked Property Recordkeeping Lock (31 CFR 501.601 — May 2025)
# Keywords/Synonyms: 10-Year Recordkeeping, 31 CFR 501.601, May 10 2025 Rule, Blocked Property Records
# Cloud, Pillar & Subject: AWS | Pillar-08-CDD-KYC | Subject-05-OFAC-SCP
# Linked Notes: Subject-05 -> Notes [1]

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
            "Sid": "EnforceTenYearOFACRetention",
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
        raise PermissionError(f"Rogue account blocked: {account}")
    return account

def enforce_ten_year_sanctions_retention(retention_years: int, immutable_worm_enabled: bool, ssm_client=None):
    verify_account_lock()
    if retention_years < 10 or not immutable_worm_enabled:
        raise ValueError("31 CFR 501.601 Violation: Sanctions and blocking records require >=10 years immutable retention")
    client = ssm_client or boto3.client("ssm", region_name=AWS_REGION)
    param_name = "/ofac/pillar08/ten-year-retention"
    try:
        client.put_parameter(Name=param_name, Value=json.dumps({"years": retention_years, "worm": True}), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm", param_name))
        return {"retention_status": "COMPLIANT_10_YEARS", "years": retention_years}
    except ClientError as exc:
        raise RuntimeError(f"Retention save error: {exc.response['Error']['Code']}") from exc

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
