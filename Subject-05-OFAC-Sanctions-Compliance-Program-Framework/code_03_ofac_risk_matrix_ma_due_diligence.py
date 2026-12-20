# Topic: OFAC Risk Matrices Onboarding & Pre/Post M&A Sanctions Due Diligence Engine
# Keywords/Synonyms: OFAC Risk Matrices, Mergers and Acquisitions, M&A Due Diligence, Pillar 2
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
            "Sid": "StoreOFACRiskAssessment",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:DeleteParameter"],
            "Resource": "arn:aws:ssm:*:*:parameter/ofac/pillar08/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts", region_name=AWS_REGION)
    account = client.get_caller_identity().get("Account")
    if account != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Unauthorized account blocked: {account}")
    return account

def assess_ofac_risk_and_ma(risk_matrix_applied: bool, pre_ma_screened: bool, post_ma_integrated: bool, ssm_client=None):
    verify_account_lock()
    if not risk_matrix_applied:
        raise ValueError("OFAC Pillar 2 Violation: Holistic Risk Matrix assessment required across customers and supply chain")
    if not (pre_ma_screened and post_ma_integrated):
        raise ValueError("OFAC Pillar 2 Violation: Both pre-acquisition and post-merger sanctions integration mandatory")
    client = ssm_client or boto3.client("ssm", region_name=AWS_REGION)
    param_name = "/ofac/pillar08/risk-assessment"
    try:
        client.put_parameter(Name=param_name, Value=json.dumps({"pillar_2": "VERIFIED", "ma_cleared": True}), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm", param_name))
        return {"pillar_2_status": "COMPLIANT", "ma_sanctions_cleared": True}
    except ClientError as exc:
        raise RuntimeError(f"Risk assessment error: {exc.response['Error']['Code']}") from exc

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
