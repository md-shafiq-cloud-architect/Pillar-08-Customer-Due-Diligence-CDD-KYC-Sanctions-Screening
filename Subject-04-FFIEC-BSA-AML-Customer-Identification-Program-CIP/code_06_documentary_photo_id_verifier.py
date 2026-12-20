# Topic: Documentary Identity Verification (Unexpired Gov Photo ID & Incorporation Docs)
# Keywords/Synonyms: Documentary Verification, Unexpired Photo ID, Articles of Incorporation, Reasonable Time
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
            "Sid": "VerifyDocumentaryCIP",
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

def verify_documentary_evidence(customer_type: str, doc_unexpired: bool, verified_within_reasonable_days: int, ssm_client=None):
    verify_account_lock()
    if customer_type.upper() == "INDIVIDUAL" and not doc_unexpired:
        raise ValueError("FFIEC CIP Rule: Unexpired government-issued photo ID mandatory for individual documentary verification")
    if verified_within_reasonable_days > 30:
        raise ValueError("FFIEC CIP Rule: Verification exceeded reasonable time window after account opening")
    client = ssm_client or boto3.client("ssm", region_name=AWS_REGION)
    param_name = "/ffiec/pillar08/cip/documentary-verify"
    try:
        client.put_parameter(Name=param_name, Value=json.dumps({"verified": True, "days": verified_within_reasonable_days}), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm", param_name))
        return {"verification_method": "DOCUMENTARY", "status": "VERIFIED"}
    except ClientError as exc:
        raise RuntimeError(f"Documentary verify error: {exc.response['Error']['Code']}") from exc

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
