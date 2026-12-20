# Topic: August 2026 BOI Final Rule vs Mandatory Bank 31 CFR 1010.230 CDD Lock
# Keywords/Synonyms: BOI Final Rule Aug 2026, CTA Exemption, 31 CFR 1010.230, Bank CDD Obligation
# Cloud, Pillar & Subject: AWS | Pillar-08-CDD-KYC | Subject-03-FinCEN-CDD
# Linked Notes: Subject-03 -> Notes [1]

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
            "Sid": "EnforceBankIndependentCDD",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:DeleteParameter"],
            "Resource": "arn:aws:ssm:*:*:parameter/fincen/pillar08/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts", region_name=AWS_REGION)
    account = client.get_caller_identity().get("Account")
    if account != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {account}")
    return account

def enforce_bank_cdd_despite_boi_exemption(is_us_domestic_entity: bool, bank_collected_bo_directly: bool, ssm_client=None):
    verify_account_lock()
    if not bank_collected_bo_directly:
        raise ValueError("31 CFR 1010.230 Violation: Domestic CTA BOI exemption does not exempt banks from collecting BO data")
    client = ssm_client or boto3.client("ssm", region_name=AWS_REGION)
    param_name = "/fincen/pillar08/cta-vs-cdd-lock"
    payload = json.dumps({"domestic_entity": is_us_domestic_entity, "bank_cdd_enforced": True})
    try:
        client.put_parameter(Name=param_name, Value=payload, Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm", param_name))
        return {"bank_cdd_obligation": "ENFORCED", "rule": "31_CFR_1010_230"}
    except ClientError as exc:
        raise RuntimeError(f"CDD lock error: {exc.response['Error']['Code']}") from exc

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
