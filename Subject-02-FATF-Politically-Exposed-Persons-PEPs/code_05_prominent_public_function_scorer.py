# Topic: Prominent Public Function Authority and Procurement Control Scorer
# Keywords/Synonyms: Prominent Public Function, Procurement Authority, Asset Disclosure, Rec 12
# Cloud, Pillar & Subject: AWS | Pillar-08-CDD-KYC | Subject-02-FATF-PEPs
# Linked Notes: Subject-02 -> Notes [1]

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
            "Sid": "ScoreProminentPublicFunction",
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
        raise PermissionError(f"Account lock failed: {account}")
    return account

def evaluate_prominent_public_function(controls_state_budget: bool, procurement_authority: bool, asset_disclosure_filed: bool, ssm_client=None):
    verify_account_lock()
    is_prominent = controls_state_budget or procurement_authority
    if is_prominent and not asset_disclosure_filed:
        raise ValueError("Governance Alert: Prominent public official missing mandatory asset disclosure record")
    client = ssm_client or boto3.client("ssm", region_name=AWS_REGION)
    param_name = "/fatf/pillar08/pep/public-function"
    try:
        client.put_parameter(Name=param_name, Value=json.dumps({"prominent": is_prominent}), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm", param_name))
        return {"prominent_public_function": is_prominent, "disclosure_verified": asset_disclosure_filed}
    except ClientError as exc:
        raise RuntimeError(f"Public function save error: {exc.response['Error']['Code']}") from exc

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
