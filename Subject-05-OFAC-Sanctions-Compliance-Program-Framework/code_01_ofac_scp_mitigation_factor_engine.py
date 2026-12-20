# Topic: OFAC Economic Sanctions Enforcement Mitigation Engine (General Factors E & F)
# Keywords/Synonyms: OFAC SCP, General Factor E, General Factor F, 31 CFR Part 501 App A, CMP Mitigation
# Cloud, Pillar & Subject: AWS | Pillar-08-CDD-KYC | Subject-05-OFAC-SCP
# Linked Notes: Subject-05 -> Notes [1]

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
            "Sid": "EvaluateOFACMitigationFactors",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:GetParameter", "ssm:DeleteParameter"],
            "Resource": "arn:aws:ssm:*:*:parameter/ofac/pillar08/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts", region_name=AWS_REGION)
    caller_id = client.get_caller_identity().get("Account")
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def evaluate_scp_enforcement_mitigation(has_formal_scp: bool, voluntary_self_disclosure: bool, willful_violation: bool, ssm_client=None):
    verify_account_lock()
    if not has_formal_scp:
        raise ValueError("OFAC Root Cause I Violation: Absence of formal SCP triggers aggravated CMP")
    if willful_violation:
        raise ValueError("OFAC Enforcement Alert: Willful violation classified as Egregious")
    mitigation_eligible = has_formal_scp and not willful_violation
    client = ssm_client or boto3.client("ssm", region_name=AWS_REGION)
    param_name = "/ofac/pillar08/mitigation-eval"
    payload = json.dumps({"factor_e_scp": True, "factor_f_vsd": voluntary_self_disclosure, "egregious": False})
    try:
        client.put_parameter(Name=param_name, Value=payload, Type="String", Overwrite=True)
        if ("ssm", param_name) not in CREATED_RESOURCES:
            CREATED_RESOURCES.append(("ssm", param_name))
        return {"mitigation_eligible": mitigation_eligible, "classification": "NON_EGREGIOUS"}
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
