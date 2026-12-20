# Topic: Non-Standard Payment Practices, AIS Manipulation & Shadow Fleet Guard (Root Cause IX)
# Keywords/Synonyms: Non-Standard Commercial Practices, Shadow Fleet, AIS Spoofing, Root Cause IX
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
            "Sid": "BlockNonStandardSanctionsEvasion",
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

def block_non_standard_trade_evasion(opaque_third_party_settlement: bool, ais_transponder_gap: bool, ssm_client=None):
    verify_account_lock()
    if opaque_third_party_settlement or ais_transponder_gap:
        raise ValueError("OFAC Root Cause IX Block: Non-standard settlement or Shadow Fleet AIS manipulation detected")
    client = ssm_client or boto3.client("ssm", region_name=AWS_REGION)
    param_name = "/ofac/pillar08/trade-evasion-guard"
    try:
        client.put_parameter(Name=param_name, Value=json.dumps({"standard_commercial": True}), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm", param_name))
        return {"trade_integrity": "VERIFIED"}
    except ClientError as exc:
        raise RuntimeError(f"Trade guard error: {exc.response['Error']['Code']}") from exc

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
