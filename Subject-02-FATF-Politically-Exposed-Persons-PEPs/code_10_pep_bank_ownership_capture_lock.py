# Topic: PEP Bank Ownership Capture Prevention & STR Non-Retaliation Lock
# Keywords/Synonyms: Supervision, Bank Ownership Capture, STR Protection, Retaliation Guard
# Cloud, Pillar & Subject: AWS | Pillar-08-CDD-KYC | Subject-02-FATF-PEPs
# Linked Notes: Subject-02 -> Notes [2]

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
            "Sid": "EnforceBankOwnershipFitProper",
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
        raise PermissionError(f"Rogue account blocked: {account}")
    return account

def enforce_bank_ownership_and_str_shield(corrupt_pep_control: bool, str_confidentiality_enforced: bool, ssm_client=None):
    verify_account_lock()
    if corrupt_pep_control:
        raise ValueError("Supervision Block: Corrupt PEP acquisition or control of financial institution denied")
    if not str_confidentiality_enforced:
        raise ValueError("Supervision Violation: STR confidentiality and anti-retaliation shield missing")
    client = ssm_client or boto3.client("ssm", region_name=AWS_REGION)
    param_name = "/fatf/pillar08/pep/supervision-shield"
    try:
        client.put_parameter(Name=param_name, Value=json.dumps({"fit_proper": True, "str_shield": True}), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm", param_name))
        return {"governance_status": "PROTECTED", "str_shield": "ACTIVE"}
    except ClientError as exc:
        raise RuntimeError(f"Supervision save error: {exc.response['Error']['Code']}") from exc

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
