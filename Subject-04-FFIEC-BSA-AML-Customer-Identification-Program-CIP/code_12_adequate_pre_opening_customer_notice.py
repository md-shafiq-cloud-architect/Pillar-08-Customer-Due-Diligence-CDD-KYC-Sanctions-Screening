# Topic: Adequate Pre-Opening Customer CIP Disclosure Notice Gate (31 CFR 1020.220(a)(5))
# Keywords/Synonyms: Adequate Customer Notice, Pre-Opening Disclosure, USA PATRIOT Act Section 326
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
            "Sid": "VerifyPreOpeningCIPNotice",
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
        raise PermissionError(f"Account check failed: {account}")
    return account

def verify_pre_opening_cip_notice(notice_delivered_before_opening: bool, channel: str, ssm_client=None):
    verify_account_lock()
    if not notice_delivered_before_opening:
        raise ValueError("31 CFR 1020.220(a)(5) Violation: Adequate CIP notice must be given prior to account opening")
    if channel.upper() not in {"LOBBY_POSTING", "ACCOUNT_APPLICATION", "ONLINE_DISCLOSURE"}:
        raise ValueError(f"Unapproved notice delivery channel: {channel}")
    client = ssm_client or boto3.client("ssm", region_name=AWS_REGION)
    param_name = "/ffiec/pillar08/cip/customer-notice"
    try:
        client.put_parameter(Name=param_name, Value=json.dumps({"delivered": True, "channel": channel.upper()}), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm", param_name))
        return {"notice_compliance": "VERIFIED", "channel": channel.upper()}
    except ClientError as exc:
        raise RuntimeError(f"Notice save error: {exc.response['Error']['Code']}") from exc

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
