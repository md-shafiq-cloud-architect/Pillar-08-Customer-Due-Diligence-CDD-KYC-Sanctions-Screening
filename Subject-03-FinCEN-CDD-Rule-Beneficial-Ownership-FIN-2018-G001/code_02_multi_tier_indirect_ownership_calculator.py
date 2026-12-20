# Topic: Multi-Tier Indirect Corporate Beneficial Ownership Calculator (FinCEN Q3 Math)
# Keywords/Synonyms: Indirect Ownership, Multi-Tier Structure, Holding Company, FinCEN Q3
# Cloud, Pillar & Subject: AWS | Pillar-08-CDD-KYC | Subject-03-FinCEN-CDD
# Linked Notes: Subject-03 -> Notes [1]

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
            "Sid": "StoreIndirectBOAudit",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:DeleteParameter"],
            "Resource": "arn:aws:ssm:*:*:parameter/fincen/pillar08/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts", region_name=AWS_REGION)
    account = client.get_caller_identity().get("Account")
    if account != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Account lock mismatch: {account}")
    return account

def calculate_indirect_beneficial_owners(ownership_chains: dict, threshold: float = 25.0, ssm_client=None):
    verify_account_lock()
    if not ownership_chains:
        raise ValueError("Ownership structure chains cannot be empty")
    beneficial_owners = {}
    for person, paths in ownership_chains.items():
        total_pct = round(sum((parent_pct / 100.0) * (sub_pct / 100.0) * 100.0 for parent_pct, sub_pct in paths), 4)
        if total_pct >= threshold:
            beneficial_owners[person] = total_pct
    client = ssm_client or boto3.client("ssm", region_name=AWS_REGION)
    param_name = "/fincen/pillar08/indirect-bo"
    try:
        client.put_parameter(Name=param_name, Value=json.dumps(beneficial_owners), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm", param_name))
        return {"beneficial_owners": beneficial_owners, "count": len(beneficial_owners)}
    except ClientError as exc:
        raise RuntimeError(f"Indirect BO save error: {exc.response['Error']['Code']}") from exc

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
