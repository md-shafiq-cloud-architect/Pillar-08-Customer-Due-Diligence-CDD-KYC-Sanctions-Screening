# Topic: Lack of Identity Verification Account Restriction, Closure & SAR Escalation Gate
# Keywords/Synonyms: Lack of Verification, Account Closure, Restrict Transactions, SAR Filing, Page 5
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
            "Sid": "HandleLackOfVerification",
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
        raise PermissionError(f"Account lock failed: {account}")
    return account

def handle_unverified_identity(identity_verified: bool, account_restricted_or_closed: bool, suspicious_indicators: bool, sar_filed: bool, ssm_client=None):
    verify_account_lock()
    if not identity_verified and not account_restricted_or_closed:
        raise ValueError("31 CFR 1020.220(a)(2)(iii) Violation: Unverified account must be restricted or closed")
    if suspicious_indicators and not sar_filed:
        raise ValueError("FFIEC CIP Rule: SAR filing mandatory when identity verification failure involves suspicious indicators")
    client = ssm_client or boto3.client("ssm", region_name=AWS_REGION)
    param_name = "/ffiec/pillar08/cip/lack-of-verification"
    try:
        client.put_parameter(Name=param_name, Value=json.dumps({"verified": identity_verified, "sar_filed": sar_filed}), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm", param_name))
        return {"remediation_status": "ENFORCED", "sar_submitted": sar_filed}
    except ClientError as exc:
        raise RuntimeError(f"Remediation save error: {exc.response['Error']['Code']}") from exc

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
