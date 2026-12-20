# Topic: Individual Managerial & Employee Sanctions Liability Accountability Lock (Root Cause X)
# Keywords/Synonyms: Individual Liability, Managerial Accountability, Enforcement Action, Root Cause X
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
            "Sid": "AuditIndividualLiabilityCompliance",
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

def verify_individual_compliance_attestation(officer_id: str, override_attempted: bool, annual_attestation_signed: bool, ssm_client=None):
    verify_account_lock()
    if override_attempted:
        raise ValueError(f"OFAC Root Cause X Alert: Individual {officer_id} flagged for unauthorized sanctions override")
    if not annual_attestation_signed:
        raise ValueError(f"Individual Accountability Violation: Officer {officer_id} missing signed SCP attestation")
    client = ssm_client or boto3.client("ssm", region_name=AWS_REGION)
    param_name = "/ofac/pillar08/individual-attestation"
    try:
        client.put_parameter(Name=param_name, Value=json.dumps({"officer": officer_id, "signed": True}), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm", param_name))
        return {"accountability_status": "VERIFIED", "officer": officer_id}
    except ClientError as exc:
        raise RuntimeError(f"Attestation save error: {exc.response['Error']['Code']}") from exc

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
