# Topic: Diplomatic & Head of State Immunity STR Filing Override Guard
# Keywords/Synonyms: Diplomatic Immunity, Head of State Immunity, STR Filing, Rec 12, Rec 20
# Cloud, Pillar & Subject: AWS | Pillar-08-CDD-KYC | Subject-02-FATF-PEPs
# Linked Notes: Subject-02 -> Notes [3]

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
            "Sid": "EnforceImmunitySTROverride",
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
        raise PermissionError(f"Account check failed: {account}")
    return account

def enforce_str_despite_immunity(claims_diplomatic_immunity: bool, suspicious_activity_detected: bool, str_filed: bool, ssm_client=None):
    verify_account_lock()
    if claims_diplomatic_immunity and suspicious_activity_detected and not str_filed:
        raise ValueError("FATF Guidance Violation: Diplomatic immunity never exempts PEP from Rec 12 or STR filing")
    client = ssm_client or boto3.client("ssm", region_name=AWS_REGION)
    param_name = "/fatf/pillar08/pep/immunity-str"
    try:
        client.put_parameter(Name=param_name, Value=json.dumps({"immunity": claims_diplomatic_immunity, "str_filed": str_filed}), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm", param_name))
        return {"compliance": "ENFORCED", "str_submitted": str_filed}
    except ClientError as exc:
        raise RuntimeError(f"Immunity STR error: {exc.response['Error']['Code']}") from exc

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
