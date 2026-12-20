# Topic: Pooled Investment Vehicle Control-Prong-Only Exemption Gate (FinCEN Q18)
# Keywords/Synonyms: Pooled Investment Vehicle, General Partner, Portfolio Manager, Control Prong, Q18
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
            "Sid": "VerifyPIVControlProng",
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
        raise PermissionError(f"Account check failed: {account}")
    return account

def verify_pooled_investment_vehicle(is_eligible_piv: bool, control_prong_verified: bool, ssm_client=None):
    verify_account_lock()
    if not is_eligible_piv:
        raise ValueError("Entity is not an exempt Pooled Investment Vehicle; full 25% ownership prong required")
    if not control_prong_verified:
        raise ValueError("FinCEN Q18 Violation: Control Prong (General Partner / Portfolio Manager) mandatory for PIV")
    client = ssm_client or boto3.client("ssm", region_name=AWS_REGION)
    param_name = "/fincen/pillar08/piv-control"
    try:
        client.put_parameter(Name=param_name, Value=json.dumps({"piv_exempt_ownership": True, "control_verified": True}), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm", param_name))
        return {"piv_status": "COMPLIANT", "ownership_prong": "EXEMPT_DYNAMIC_POOL"}
    except ClientError as exc:
        raise RuntimeError(f"PIV save error: {exc.response['Error']['Code']}") from exc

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
