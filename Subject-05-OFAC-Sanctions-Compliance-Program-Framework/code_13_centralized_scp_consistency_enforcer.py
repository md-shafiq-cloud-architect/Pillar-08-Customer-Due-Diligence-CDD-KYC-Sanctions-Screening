# Topic: Centralized Global SCP Governance & Uniform Escalation Enforcer (Root Cause VIII)
# Keywords/Synonyms: De-Centralized Compliance, Centralized SCP, Uniform Policy, Root Cause VIII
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
            "Sid": "EnforceCentralizedSCP",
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

def enforce_centralized_scp_uniformity(central_authority_active: bool, branch_policy_drift: bool, ssm_client=None):
    verify_account_lock()
    if not central_authority_active or branch_policy_drift:
        raise ValueError("OFAC Root Cause VIII Violation: De-centralized compliance drift across branches prohibited")
    client = ssm_client or boto3.client("ssm", region_name=AWS_REGION)
    param_name = "/ofac/pillar08/centralized-scp"
    try:
        client.put_parameter(Name=param_name, Value=json.dumps({"centralized": True, "drift": False}), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm", param_name))
        return {"governance_model": "CENTRALIZED_UNIFORM"}
    except ClientError as exc:
        raise RuntimeError(f"Centralized SCP error: {exc.response['Error']['Code']}") from exc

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
