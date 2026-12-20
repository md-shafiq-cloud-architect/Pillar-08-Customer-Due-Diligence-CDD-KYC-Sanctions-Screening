# Topic: OFAC 50 Percent Rule Aggregated SDN/Blocked Ownership Blocker (Root Cause VII)
# Keywords/Synonyms: OFAC 50 Percent Rule, Aggregated Ownership, Blocked Entity, CDD, Root Cause VII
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
            "Sid": "EnforceOFAC50PercentRule",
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
        raise PermissionError(f"Account check failed: {account}")
    return account

def evaluate_ofac_50_percent_rule(sdn_owner_percentages: list, ssm_client=None):
    verify_account_lock()
    aggregated_sdn_pct = sum(sdn_owner_percentages)
    if aggregated_sdn_pct >= 50.0:
        raise ValueError(f"OFAC 50 Percent Rule Block: Aggregated SDN ownership is {aggregated_sdn_pct}% (>=50%)")
    client = ssm_client or boto3.client("ssm", region_name=AWS_REGION)
    param_name = "/ofac/pillar08/fifty-percent-rule"
    try:
        client.put_parameter(Name=param_name, Value=json.dumps({"aggregated_sdn_pct": aggregated_sdn_pct}), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm", param_name))
        return {"entity_blocked": False, "aggregated_sdn_pct": aggregated_sdn_pct}
    except ClientError as exc:
        raise RuntimeError(f"50% rule error: {exc.response['Error']['Code']}") from exc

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
