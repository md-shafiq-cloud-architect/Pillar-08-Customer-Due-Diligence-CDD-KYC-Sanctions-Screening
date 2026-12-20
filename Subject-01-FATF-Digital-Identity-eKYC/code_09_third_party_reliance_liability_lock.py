# Topic: FATF Rec 17 Third-Party IDSP Reliance & Liability Lock
# Keywords/Synonyms: FATF Digital ID, CDD, eKYC, NIST SP 800-63-4, eIDAS 2.0, GOV.UK Wallet
# Cloud, Pillar & Subject: AWS | Pillar-08-CDD-KYC | Subject-01-FATF-Digital-ID
# Linked Notes: Subject-01 -> Notes [3]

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
            "Sid": "EnforceFATFDigitalIDGuard",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:GetParameter", "ssm:DeleteParameter"],
            "Resource": "arn:aws:ssm:*:*:parameter/fatf/pillar08/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts", region_name=AWS_REGION)
    caller_id = client.get_caller_identity().get("Account")
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def verify_third_party_reliance(ssm_client=None, **kwargs):
    verify_account_lock()
    if not kwargs.get('idsp_regulated', True) or not kwargs.get('bank_retains_liability', True):
        raise ValueError("FATF Policy Violation Blocked: FATF Rec 17 Third-Party IDSP Reliance & Liability Lock")
    client = ssm_client or boto3.client("ssm", region_name=AWS_REGION)
    param_name = "/fatf/pillar08/code-09-third-party-reliance-liability-lock"
    try:
        client.put_parameter(Name=param_name, Value=json.dumps({"status": "ACTIVE", "notes": "[3]"}), Type="String", Overwrite=True)
        if ("ssm", param_name) not in CREATED_RESOURCES:
            CREATED_RESOURCES.append(("ssm", param_name))
        return {"status": "VERIFIED", "guard": "FATF Rec 17 Third-Party IDSP Reliance & Liability Lock", "param": param_name}
    except ClientError as exc:
        raise RuntimeError(f"AWS SSM error: {exc.response['Error']['Code']}") from exc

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
