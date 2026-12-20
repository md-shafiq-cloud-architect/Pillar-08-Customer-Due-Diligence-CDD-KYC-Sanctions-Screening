# Topic: Beneficial Owner and Life Insurance Beneficiary Pre-Payout PEP Gate
# Keywords/Synonyms: Beneficial Owner, Life Insurance Beneficiary, Rec 12, Pre-Payout Check
# Cloud, Pillar & Subject: AWS | Pillar-08-CDD-KYC | Subject-02-FATF-PEPs
# Linked Notes: Subject-02 -> Notes [1, 2]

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
            "Sid": "AuditBOAndInsurancePEP",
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
        raise PermissionError(f"Unauthorized account blocked: {account}")
    return account

def verify_bo_and_insurance_pep(bo_screened: bool, insurance_payout_pending: bool, beneficiary_screened: bool, ssm_client=None):
    verify_account_lock()
    if not bo_screened:
        raise ValueError("FATF Rec 12 Block: Beneficial Owner PEP screening incomplete")
    if insurance_payout_pending and not beneficiary_screened:
        raise ValueError("FATF Rec 12 Block: Life insurance payout blocked until beneficiary PEP status verified")
    client = ssm_client or boto3.client("ssm", region_name=AWS_REGION)
    param_name = "/fatf/pillar08/pep/bo-insurance-gate"
    try:
        client.put_parameter(Name=param_name, Value=json.dumps({"bo": True, "beneficiary": beneficiary_screened}), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm", param_name))
        return {"gate_status": "CLEARED", "payout_authorized": True}
    except ClientError as exc:
        raise RuntimeError(f"BO gate error: {exc.response['Error']['Code']}") from exc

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
