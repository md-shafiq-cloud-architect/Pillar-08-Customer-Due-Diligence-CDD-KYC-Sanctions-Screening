# Topic: Point-of-Sale Private Label Retail Credit $50,000 Exemption Guard (FinCEN Q29)
# Keywords/Synonyms: Private Label Retail Credit, Point of Sale, $50,000 Limit, FinCEN Q29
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
            "Sid": "EnforceRetailCreditCap",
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
        raise PermissionError(f"Account check failed: {account}")
    return account

def verify_retail_credit_exemption(opened_at_pos: bool, credit_limit_usd: float, bo_verified: bool, ssm_client=None):
    verify_account_lock()
    eligible_exempt = opened_at_pos and credit_limit_usd <= 50000.0
    if not eligible_exempt and not bo_verified:
        raise ValueError("FinCEN Q29 Violation: Retail credit over $50,000 or non-POS requires full BO verification")
    client = ssm_client or boto3.client("ssm", region_name=AWS_REGION)
    param_name = "/fincen/pillar08/retail-credit"
    try:
        client.put_parameter(Name=param_name, Value=json.dumps({"exempt": eligible_exempt, "limit": credit_limit_usd}), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm", param_name))
        return {"retail_credit_status": "APPROVED", "bo_exempt": eligible_exempt}
    except ClientError as exc:
        raise RuntimeError(f"Retail credit save error: {exc.response['Error']['Code']}") from exc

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
