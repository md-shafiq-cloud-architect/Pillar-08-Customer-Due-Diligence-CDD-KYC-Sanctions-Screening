# Topic: FATF Rec 18 Internal Controls, Staff PEP Training & Independent Audit Lock
# Keywords/Synonyms: FATF Rec 18, Internal Controls, Staff Training, Independent Audit
# Cloud, Pillar & Subject: AWS | Pillar-08-CDD-KYC | Subject-02-FATF-PEPs
# Linked Notes: Subject-02 -> Notes [3]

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
            "Sid": "VerifyRec18InternalControls",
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
        raise PermissionError(f"Unauthorized account blocked: {account}")
    return account

def verify_rec18_pep_controls(written_policy_active: bool, staff_trained: bool, independent_audit_passed: bool, ssm_client=None):
    verify_account_lock()
    if not (written_policy_active and staff_trained and independent_audit_passed):
        raise ValueError("FATF Rec 18 Violation: Written PEP policies, training, and independent audit all required")
    client = ssm_client or boto3.client("ssm", region_name=AWS_REGION)
    param_name = "/fatf/pillar08/pep/rec18-controls"
    try:
        client.put_parameter(Name=param_name, Value=json.dumps({"rec18": "COMPLIANT"}), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm", param_name))
        return {"rec18_status": "COMPLIANT", "audit": "VERIFIED"}
    except ClientError as exc:
        raise RuntimeError(f"Rec 18 save error: {exc.response['Error']['Code']}") from exc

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
