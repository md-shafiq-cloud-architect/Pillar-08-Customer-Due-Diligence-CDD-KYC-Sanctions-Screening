# Topic: Foreign Subsidiary Facilitation & U.S.-Origin Re-Export Blocker (Root Causes III & IV)
# Keywords/Synonyms: Facilitation, Foreign Subsidiary, U.S. Origin Goods, Re-export, Root Cause III IV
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
            "Sid": "BlockSanctionsFacilitation",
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
        raise PermissionError(f"Account lock failed: {account}")
    return account

def block_facilitation_and_reexport(us_person_involved: bool, us_origin_tech_or_goods: bool, target_sanctioned: bool, ofac_license_held: bool, ssm_client=None):
    verify_account_lock()
    if target_sanctioned and (us_person_involved or us_origin_tech_or_goods) and not ofac_license_held:
        raise ValueError("OFAC Root Cause III/IV Block: Prohibited facilitation or unauthorized U.S.-origin re-export")
    client = ssm_client or boto3.client("ssm", region_name=AWS_REGION)
    param_name = "/ofac/pillar08/facilitation-guard"
    try:
        client.put_parameter(Name=param_name, Value=json.dumps({"cleared": True, "licensed": ofac_license_held}), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm", param_name))
        return {"nexus_clearance": "APPROVED", "licensed": ofac_license_held}
    except ClientError as exc:
        raise RuntimeError(f"Facilitation save error: {exc.response['Error']['Code']}") from exc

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
