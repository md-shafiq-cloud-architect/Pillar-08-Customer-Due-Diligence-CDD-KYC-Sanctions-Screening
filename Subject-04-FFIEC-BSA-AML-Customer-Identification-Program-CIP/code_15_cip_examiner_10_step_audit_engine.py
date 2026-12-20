# Topic: FFIEC Examiner 10-Step CIP Testing & Sample Account Audit Engine (Pages 9-12)
# Keywords/Synonyms: FFIEC Examination Procedures, 10-Step Audit, Sample Accounts, CIP Testing
# Cloud, Pillar & Subject: AWS | Pillar-08-CDD-KYC | Subject-04-FFIEC-CIP
# Linked Notes: Subject-04 -> Notes [1]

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
            "Sid": "RunFFIECExaminerCIPAudit",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:DeleteParameter"],
            "Resource": "arn:aws:ssm:*:*:parameter/ffiec/pillar08/cip/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts", region_name=AWS_REGION)
    account = client.get_caller_identity().get("Account")
    if account != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {account}")
    return account

def run_ffiec_cip_examination_audit(steps_completed: int, sample_accounts_tested: int, exceptions_resolved: bool, ssm_client=None):
    verify_account_lock()
    if steps_completed < 10 or sample_accounts_tested < 1 or not exceptions_resolved:
        raise ValueError("FFIEC Examination Failure: All 10 CIP testing steps, sample audit, and exception resolution required")
    client = ssm_client or boto3.client("ssm", region_name=AWS_REGION)
    param_name = "/ffiec/pillar08/cip/examiner-audit"
    try:
        client.put_parameter(Name=param_name, Value=json.dumps({"steps": steps_completed, "samples": sample_accounts_tested}), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm", param_name))
        return {"examination_result": "SATISFACTORY", "steps_verified": steps_completed}
    except ClientError as exc:
        raise RuntimeError(f"Examiner audit error: {exc.response['Error']['Code']}") from exc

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
