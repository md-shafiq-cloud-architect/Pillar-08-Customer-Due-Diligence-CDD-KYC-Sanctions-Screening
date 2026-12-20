# Topic: Foreign, Domestic, and International Organisation PEP Classification Engine
# Keywords/Synonyms: Foreign PEP, Domestic PEP, International Organisation PEP, UNCAC Art 52
# Cloud, Pillar & Subject: AWS | Pillar-08-CDD-KYC | Subject-02-FATF-PEPs
# Linked Notes: Subject-02 -> Notes [1]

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
            "Sid": "StorePEPClassification",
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

def classify_pep_category(pep_type: str, seniority_level: str, ssm_client=None):
    verify_account_lock()
    valid_types = {"FOREIGN_PEP", "DOMESTIC_PEP", "INTL_ORG_PEP"}
    if pep_type.upper() not in valid_types:
        raise ValueError(f"Invalid PEP category: {pep_type}")
    if pep_type.upper() == "INTL_ORG_PEP" and seniority_level.upper() in {"JUNIOR", "MIDDLE"}:
        raise ValueError("FATF Rec 12 Scope: Middle or junior ranking international org staff excluded from PEP status")
    client = ssm_client or boto3.client("ssm", region_name=AWS_REGION)
    param_name = "/fatf/pillar08/pep/category"
    try:
        client.put_parameter(Name=param_name, Value=json.dumps({"type": pep_type.upper()}), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm", param_name))
        return {"pep_category": pep_type.upper(), "seniority": seniority_level.upper()}
    except ClientError as exc:
        raise RuntimeError(f"Classification save error: {exc.response['Error']['Code']}") from exc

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
