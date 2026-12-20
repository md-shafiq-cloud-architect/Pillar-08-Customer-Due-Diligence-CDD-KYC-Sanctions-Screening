# Topic: OFAC SCP Pillar 5 Annual Risk-Based Employee & Stakeholder Training Gate
# Keywords/Synonyms: Annual Training, Risk-Based Training, Stakeholders, Pillar 5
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
            "Sid": "EnforceAnnualOFACTraining",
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
        raise PermissionError(f"Rogue account blocked: {account}")
    return account

def verify_annual_ofac_training(days_since_last_training: int, role_tailored: bool, stakeholders_included: bool, ssm_client=None):
    verify_account_lock()
    if days_since_last_training > 365 or not role_tailored or not stakeholders_included:
        raise ValueError("OFAC Pillar 5 Violation: Role-specific annual training for staff and stakeholders mandatory")
    client = ssm_client or boto3.client("ssm", region_name=AWS_REGION)
    param_name = "/ofac/pillar08/annual-training"
    try:
        client.put_parameter(Name=param_name, Value=json.dumps({"pillar_5": "CURRENT", "days": days_since_last_training}), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm", param_name))
        return {"pillar_5_status": "COMPLIANT", "days_elapsed": days_since_last_training}
    except ClientError as exc:
        raise RuntimeError(f"Training save error: {exc.response['Error']['Code']}") from exc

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
