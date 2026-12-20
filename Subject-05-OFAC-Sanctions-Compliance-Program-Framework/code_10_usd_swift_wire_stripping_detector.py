# Topic: U.S. Financial System Wire Stripping & Sanctioned Origin Masking Detector (Root Cause V)
# Keywords/Synonyms: Wire Stripping, USD Clearing, SWIFT Message Manipulation, Root Cause V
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
            "Sid": "DetectWireStrippingInUSD",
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

def detect_usd_wire_stripping(currency: str, originator_stripped: bool, sanctioned_nexus: bool, ssm_client=None):
    verify_account_lock()
    if currency.upper() == "USD" and (originator_stripped or sanctioned_nexus):
        raise ValueError("OFAC Root Cause V Block: Wire stripping or sanctioned USD clearing strictly prohibited")
    client = ssm_client or boto3.client("ssm", region_name=AWS_REGION)
    param_name = "/ofac/pillar08/wire-stripping-guard"
    try:
        client.put_parameter(Name=param_name, Value=json.dumps({"currency": currency.upper(), "intact": True}), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm", param_name))
        return {"wire_integrity": "VERIFIED", "currency": currency.upper()}
    except ClientError as exc:
        raise RuntimeError(f"Wire guard error: {exc.response['Error']['Code']}") from exc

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
