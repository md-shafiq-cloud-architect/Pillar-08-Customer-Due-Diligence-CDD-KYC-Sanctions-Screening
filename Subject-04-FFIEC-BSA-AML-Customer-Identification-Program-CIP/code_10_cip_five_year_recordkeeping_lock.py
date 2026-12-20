# Topic: Five-Year Post-Closure CIP Information & Verification Method Recordkeeping Lock
# Keywords/Synonyms: CIP Recordkeeping, 5-Year Retention, Verification Description, 31 CFR 1020.220(a)(3)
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
            "Sid": "EnforceCIPRecordkeeping",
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

def enforce_cip_recordkeeping(identifying_info_retained_years: float, verification_method_logged: bool, ssm_client=None):
    verify_account_lock()
    if identifying_info_retained_years < 5.0 or not verification_method_logged:
        raise ValueError("31 CFR 1020.220(a)(3) Violation: CIP data and verification method log must be kept 5 years post-closure")
    client = ssm_client or boto3.client("ssm", region_name=AWS_REGION)
    param_name = "/ffiec/pillar08/cip/recordkeeping"
    try:
        client.put_parameter(Name=param_name, Value=json.dumps({"years": identifying_info_retained_years, "logged": True}), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm", param_name))
        return {"recordkeeping_status": "COMPLIANT", "retention_years": identifying_info_retained_years}
    except ClientError as exc:
        raise RuntimeError(f"Recordkeeping error: {exc.response['Error']['Code']}") from exc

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
