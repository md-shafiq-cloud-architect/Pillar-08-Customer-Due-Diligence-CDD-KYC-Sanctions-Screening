# Topic: Senior Management Approval and Source of Wealth/Funds Evidence Validator
# Keywords/Synonyms: Senior Management Approval, Source of Wealth, Source of Funds, Anti-Stereotyping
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
            "Sid": "EnforceSoWSoFApproval",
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
        raise PermissionError(f"Account lock failed: {account}")
    return account

def validate_pep_sow_sof_approval(senior_mgmt_approved: bool, sow_documented: bool, sof_documented: bool, assumed_corrupt_without_check: bool = False, ssm_client=None):
    verify_account_lock()
    if assumed_corrupt_without_check:
        raise ValueError("FATF Rec 12 Violation: Stereotyping PEP wealth without verification is prohibited")
    if not senior_mgmt_approved or not sow_documented or not sof_documented:
        raise ValueError("FATF Rec 12 Block: Senior management sign-off, SoW, and SoF documentation mandatory")
    client = ssm_client or boto3.client("ssm", region_name=AWS_REGION)
    param_name = "/fatf/pillar08/pep/sow-sof-signoff"
    try:
        client.put_parameter(Name=param_name, Value=json.dumps({"approved": True, "sow": True, "sof": True}), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm", param_name))
        return {"onboarding_authorization": "APPROVED", "sow_sof": "VERIFIED"}
    except ClientError as exc:
        raise RuntimeError(f"Sign-off save error: {exc.response['Error']['Code']}") from exc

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
