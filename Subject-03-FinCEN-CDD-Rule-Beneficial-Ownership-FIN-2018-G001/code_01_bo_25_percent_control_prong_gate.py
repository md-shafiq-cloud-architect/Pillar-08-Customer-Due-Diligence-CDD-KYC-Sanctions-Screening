# Topic: 25% Ownership Prong and Mandatory Control Prong Verification Gate (31 CFR 1010.230)
# Keywords/Synonyms: Beneficial Ownership, 25% Threshold, Control Prong, FinCEN FIN-2018-G001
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
            "Sid": "EnforceFinCENBOProngs",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:GetParameter", "ssm:DeleteParameter"],
            "Resource": "arn:aws:ssm:*:*:parameter/fincen/pillar08/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts", region_name=AWS_REGION)
    caller_id = client.get_caller_identity().get("Account")
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_bo_ownership_and_control(owners_pct: list, control_person_verified: bool, custom_threshold: float = 25.0, ssm_client=None):
    verify_account_lock()
    if not control_person_verified:
        raise ValueError("FinCEN CDD Rule Violation: At least one Control Prong individual is mandatory")
    qualifying = [pct for pct in owners_pct if pct >= custom_threshold]
    client = ssm_client or boto3.client("ssm", region_name=AWS_REGION)
    param_name = "/fincen/pillar08/bo-prongs"
    payload = json.dumps({"threshold": custom_threshold, "qualifying_count": len(qualifying), "control_verified": True})
    try:
        client.put_parameter(Name=param_name, Value=payload, Type="String", Overwrite=True)
        if ("ssm", param_name) not in CREATED_RESOURCES:
            CREATED_RESOURCES.append(("ssm", param_name))
        return {"status": "COMPLIANT", "qualifying_owners": len(qualifying), "threshold": custom_threshold}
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
