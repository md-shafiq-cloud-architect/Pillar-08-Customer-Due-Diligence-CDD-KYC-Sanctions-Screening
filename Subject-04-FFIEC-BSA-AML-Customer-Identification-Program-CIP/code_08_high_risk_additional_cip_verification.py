# Topic: Additional Verification Procedures for High-Risk & Non-Face-to-Face Customers
# Keywords/Synonyms: Additional Verification, High-Risk Customers, Combined Methods, FFIEC Page 5
# Cloud, Pillar & Subject: AWS | Pillar-08-CDD-KYC | Subject-04-FFIEC-CIP
# Linked Notes: Subject-04 -> Notes [1]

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
            "Sid": "EnforceHighRiskAdditionalCIP",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:DeleteParameter"],
            "Resource": "arn:aws:ssm:*:*:parameter/ffiec/pillar08/cip/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts", region_name=AWS_REGION)
    account = client.get_caller_identity().get("Account")
    if account != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {account}")
    return account

def enforce_additional_verification(high_risk_profile: bool, documentary_done: bool, non_documentary_done: bool, ssm_client=None):
    verify_account_lock()
    if high_risk_profile and not (documentary_done and non_documentary_done):
        raise ValueError("FFIEC CIP Page 5 Rule: High-risk accounts require combined documentary and non-documentary verification")
    if not (documentary_done or non_documentary_done):
        raise ValueError("At least one verification method is mandatory")
    client = ssm_client or boto3.client("ssm", region_name=AWS_REGION)
    param_name = "/ffiec/pillar08/cip/additional-verification"
    try:
        client.put_parameter(Name=param_name, Value=json.dumps({"high_risk": high_risk_profile, "dual_verified": documentary_done and non_documentary_done}), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm", param_name))
        return {"additional_cip": "VERIFIED", "dual_method": documentary_done and non_documentary_done}
    except ClientError as exc:
        raise RuntimeError(f"Additional verify error: {exc.response['Error']['Code']}") from exc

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
