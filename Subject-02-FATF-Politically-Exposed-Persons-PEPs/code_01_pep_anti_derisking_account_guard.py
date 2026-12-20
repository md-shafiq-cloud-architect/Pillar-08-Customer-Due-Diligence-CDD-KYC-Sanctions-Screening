# Topic: Anti-De-Risking Guard Preventing Blanket PEP Account Closure (FATF Rec 12 & Feb 2025)
# Keywords/Synonyms: PEP, Anti-De-Risking, FATF Rec 12, Account Closure, Preventive Measure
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
            "Sid": "EnforcePEPAntiDeRiskingAudit",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:GetParameter", "ssm:DeleteParameter"],
            "Resource": "arn:aws:ssm:*:*:parameter/fatf/pillar08/pep/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts", region_name=AWS_REGION)
    caller_id = client.get_caller_identity().get("Account")
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_pep_anti_derisking(is_pep: bool, closure_reason: str, ssm_client=None):
    verify_account_lock()
    if is_pep and closure_reason.upper() == "PEP_STATUS_ONLY":
        raise ValueError("FATF Rec 12 & Feb 2025 Violation: Blanket account closure solely due to PEP status prohibited")
    client = ssm_client or boto3.client("ssm", region_name=AWS_REGION)
    param_name = "/fatf/pillar08/pep/anti-derisking"
    payload = json.dumps({"is_pep": is_pep, "decision": "PREVENTIVE_EDD_ALLOWED", "reason": closure_reason})
    try:
        client.put_parameter(Name=param_name, Value=payload, Type="String", Overwrite=True)
        if ("ssm", param_name) not in CREATED_RESOURCES:
            CREATED_RESOURCES.append(("ssm", param_name))
        return {"status": "COMPLIANT", "action": "APPLY_RISK_BASED_CDD"}
    except ClientError as exc:
        raise RuntimeError(f"SSM error: {exc.response['Error']['Code']}") from exc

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
