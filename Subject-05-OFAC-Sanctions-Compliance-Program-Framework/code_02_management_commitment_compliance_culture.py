# Topic: OFAC SCP Pillar 1 Management Commitment, Sanctions Officer & Culture of Compliance
# Keywords/Synonyms: Management Commitment, Sanctions Compliance Officer, Culture of Compliance, Pillar 1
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
            "Sid": "VerifyManagementCommitment",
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
        raise PermissionError(f"Account lock mismatch: {account}")
    return account

def verify_management_commitment(officer_appointed: bool, adequate_budget: bool, non_retaliation_reporting: bool, ssm_client=None):
    verify_account_lock()
    if not (officer_appointed and adequate_budget and non_retaliation_reporting):
        raise ValueError("OFAC Pillar 1 Violation: Dedicated Sanctions Officer, budget, and retaliation-free reporting mandatory")
    client = ssm_client or boto3.client("ssm", region_name=AWS_REGION)
    param_name = "/ofac/pillar08/management-commitment"
    try:
        client.put_parameter(Name=param_name, Value=json.dumps({"pillar_1": "ACTIVE"}), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm", param_name))
        return {"pillar_1_status": "COMPLIANT", "culture_of_compliance": True}
    except ClientError as exc:
        raise RuntimeError(f"Commitment save error: {exc.response['Error']['Code']}") from exc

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
