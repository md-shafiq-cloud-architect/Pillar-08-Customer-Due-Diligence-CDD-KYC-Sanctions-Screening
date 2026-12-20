# Topic: OFAC SCP Pillar 4 Independent Testing, Auditing & Immediate Deficiency Remediation
# Keywords/Synonyms: Testing and Auditing, Independent Auditor, Software Deficiency, Pillar 4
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
            "Sid": "TrackIndependentSCPAudit",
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
        raise PermissionError(f"Account check failed: {account}")
    return account

def verify_independent_scp_audit(auditor_independent: bool, software_tested: bool, open_deficiencies_remediated: bool, ssm_client=None):
    verify_account_lock()
    if not (auditor_independent and software_tested):
        raise ValueError("OFAC Pillar 4 Violation: Independent audit and screening software validation mandatory")
    if not open_deficiencies_remediated:
        raise ValueError("OFAC Pillar 4 Alert: Identified screening deficiencies require immediate remediation")
    client = ssm_client or boto3.client("ssm", region_name=AWS_REGION)
    param_name = "/ofac/pillar08/independent-audit"
    try:
        client.put_parameter(Name=param_name, Value=json.dumps({"pillar_4": "PASSED"}), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm", param_name))
        return {"pillar_4_status": "VERIFIED", "remediated": True}
    except ClientError as exc:
        raise RuntimeError(f"Audit save error: {exc.response['Error']['Code']}") from exc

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
