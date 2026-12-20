# Topic: Representative Certification, CIP Photocopy & U.S. Person SSN-Only Guard (Nov 2026)
# Keywords/Synonyms: Appendix A Certification, CIP Photocopy, SSN vs ITIN, RIN 1506-AB78
# Cloud, Pillar & Subject: AWS | Pillar-08-CDD-KYC | Subject-03-FinCEN-CDD
# Linked Notes: Subject-03 -> Notes [1]

import json
import os
import re
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.environ.get("EXPECTED_ACCOUNT_ID", "123456789012")
AWS_REGION = os.environ.get("AWS_REGION", "us-east-1")
CREATED_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "ValidateCIPAndTINCompliance",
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
        raise PermissionError(f"Unauthorized account blocked: {account}")
    return account

def validate_bo_cip_and_tin(is_us_person: bool, tin_type: str, tin_value: str, photocopy_id_verified: bool, ssm_client=None):
    verify_account_lock()
    if not photocopy_id_verified:
        raise ValueError("CIP Verification Failed: Documentary ID or valid photocopy required")
    if is_us_person and tin_type.upper() != "SSN":
        raise ValueError("FinCEN Nov 2026 Rule: ITIN prohibited for U.S. Persons; valid SSN required")
    if is_us_person and not re.match(r"^\d{3}-\d{2}-\d{4}$", tin_value):
        raise ValueError("Invalid U.S. SSN format detected")
    client = ssm_client or boto3.client("ssm", region_name=AWS_REGION)
    param_name = "/fincen/pillar08/cip-tin-check"
    try:
        client.put_parameter(Name=param_name, Value=json.dumps({"us_person": is_us_person, "tin_type": tin_type.upper()}), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm", param_name))
        return {"cip_status": "VERIFIED", "stored_internally": True}
    except ClientError as exc:
        raise RuntimeError(f"CIP save error: {exc.response['Error']['Code']}") from exc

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
