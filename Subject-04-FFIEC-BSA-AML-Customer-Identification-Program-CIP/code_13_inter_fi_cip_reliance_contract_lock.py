# Topic: Reliance on Another Federal Regulated Financial Institution for CIP Performance
# Keywords/Synonyms: CIP Reliance, Federal Functional Regulator, Annual Certification, 31 CFR 1020.220(a)(6)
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
            "Sid": "EnforceCIPRelianceContract",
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

def validate_cip_reliance_arrangement(reliance_reasonable: bool, partner_federally_regulated: bool, annual_certification_signed: bool, ssm_client=None):
    verify_account_lock()
    if not (reliance_reasonable and partner_federally_regulated and annual_certification_signed):
        raise ValueError("31 CFR 1020.220(a)(6) Violation: Valid CIP reliance requires reasonable basis, federal regulator, and annual certification")
    client = ssm_client or boto3.client("ssm", region_name=AWS_REGION)
    param_name = "/ffiec/pillar08/cip/inter-fi-reliance"
    try:
        client.put_parameter(Name=param_name, Value=json.dumps({"reliance_valid": True}), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm", param_name))
        return {"cip_reliance_status": "APPROVED", "annual_cert": True}
    except ClientError as exc:
        raise RuntimeError(f"Reliance save error: {exc.response['Error']['Code']}") from exc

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
