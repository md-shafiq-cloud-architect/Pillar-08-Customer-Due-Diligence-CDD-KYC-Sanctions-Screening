# Topic: Annex 1 & Rec 24 Shell Company, Salary Mismatch & Rounded Transaction Detector
# Keywords/Synonyms: Shell Company, Rec 24 Multi-Pronged BO, Rounded Amounts, Annex 1 Red Flags
# Cloud, Pillar & Subject: AWS | Pillar-08-CDD-KYC | Subject-02-FATF-PEPs
# Linked Notes: Subject-02 -> Notes [1, 3]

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
            "Sid": "DetectPEPRedFlagAnomalies",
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
        raise PermissionError(f"Account lock mismatch: {account}")
    return account

def detect_pep_annex1_redflags(unverified_shell_entity: bool, wealth_exceeds_official_salary: bool, tx_amount: float, ssm_client=None):
    verify_account_lock()
    if unverified_shell_entity:
        raise ValueError("FATF Rec 24 & Annex 1 Alert: Opaque shell company shielding PEP beneficial owner blocked")
    if wealth_exceeds_official_salary and tx_amount >= 100000 and tx_amount % 10000 == 0:
        raise ValueError("Annex 1 Red Flag: Unexplained rounded large transaction inconsistent with official salary")
    client = ssm_client or boto3.client("ssm", region_name=AWS_REGION)
    param_name = "/fatf/pillar08/pep/redflag-check"
    try:
        client.put_parameter(Name=param_name, Value=json.dumps({"tx_amount": tx_amount, "clear": True}), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm", param_name))
        return {"redflag_status": "CLEAR", "verified_amount": tx_amount}
    except ClientError as exc:
        raise RuntimeError(f"Redflag save error: {exc.response['Error']['Code']}") from exc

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
