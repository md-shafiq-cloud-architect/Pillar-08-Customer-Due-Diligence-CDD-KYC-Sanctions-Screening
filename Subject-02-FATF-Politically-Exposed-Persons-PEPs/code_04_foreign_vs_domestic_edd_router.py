# Topic: Mandatory Foreign PEP EDD vs Risk-Based Domestic/IO PEP Due Diligence Router
# Keywords/Synonyms: Foreign PEP EDD, Domestic PEP, Risk-Based Approach, FATF Rec 12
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
            "Sid": "RoutePEPDueDiligence",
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
        raise PermissionError(f"Rogue account rejected: {account}")
    return account

def route_pep_due_diligence(pep_category: str, high_risk_indicators: bool, edd_enabled: bool, ssm_client=None):
    verify_account_lock()
    cat = pep_category.upper()
    if cat == "FOREIGN_PEP" and not edd_enabled:
        raise ValueError("FATF Rec 12 Violation: Foreign PEPs are always high-risk and require mandatory EDD")
    if cat in {"DOMESTIC_PEP", "INTL_ORG_PEP"} and high_risk_indicators and not edd_enabled:
        raise ValueError("FATF Rec 12 Violation: High-risk Domestic/IO PEP requires EDD")
    applied_level = "ENHANCED_DD" if edd_enabled else "STANDARD_CDD"
    client = ssm_client or boto3.client("ssm", region_name=AWS_REGION)
    param_name = "/fatf/pillar08/pep/dd-routing"
    try:
        client.put_parameter(Name=param_name, Value=json.dumps({"category": cat, "dd": applied_level}), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm", param_name))
        return {"pep_category": cat, "applied_due_diligence": applied_level}
    except ClientError as exc:
        raise RuntimeError(f"Routing error: {exc.response['Error']['Code']}") from exc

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
