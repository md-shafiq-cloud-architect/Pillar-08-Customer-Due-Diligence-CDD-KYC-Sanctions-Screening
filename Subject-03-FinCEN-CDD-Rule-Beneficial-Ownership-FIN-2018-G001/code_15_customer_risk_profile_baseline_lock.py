# Topic: Customer Relationship Nature & Purpose Risk Profile Baseline Lock (FinCEN Q34-Q37)
# Keywords/Synonyms: Customer Risk Profile, Nature and Purpose, Safe Deposit Box, Baseline, Q34-Q37
# Cloud, Pillar & Subject: AWS | Pillar-08-CDD-KYC | Subject-03-FinCEN-CDD
# Linked Notes: Subject-03 -> Notes [2]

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
            "Sid": "StoreCustomerRiskBaseline",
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
        raise PermissionError(f"Rogue account blocked: {account}")
    return account

def enforce_customer_risk_baseline(product_type: str, nature_purpose_documented: bool, ssm_client=None):
    verify_account_lock()
    self_evident = product_type.upper() == "SAFE_DEPOSIT_BOX"
    if not self_evident and not nature_purpose_documented:
        raise ValueError("FinCEN Q35/Q37 Violation: Nature and purpose baseline mandatory for non-self-evident accounts")
    client = ssm_client or boto3.client("ssm", region_name=AWS_REGION)
    param_name = "/fincen/pillar08/risk-profile-baseline"
    try:
        client.put_parameter(Name=param_name, Value=json.dumps({"product": product_type.upper(), "baseline_set": True}), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm", param_name))
        return {"risk_baseline_status": "ESTABLISHED", "self_evident_product": self_evident}
    except ClientError as exc:
        raise RuntimeError(f"Baseline save error: {exc.response['Error']['Code']}") from exc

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
