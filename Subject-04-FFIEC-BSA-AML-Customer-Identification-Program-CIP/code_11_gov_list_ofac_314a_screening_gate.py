# Topic: Government List Comparison, OFAC & FinCEN Section 314(a) Screening Gate
# Keywords/Synonyms: Government Lists, OFAC Sanctions, Section 314(a), 31 CFR 1010.520, Page 6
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
            "Sid": "EnforceOFACAnd314aScreening",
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
        raise PermissionError(f"Unauthorized account blocked: {account}")
    return account

def verify_sanctions_and_314a_screening(ofac_screened: bool, section_314a_checked: bool, sanctions_hit: bool, ssm_client=None):
    verify_account_lock()
    if not ofac_screened or not section_314a_checked:
        raise ValueError("FFIEC CIP Page 6 Rule: Independent OFAC and 31 CFR 1010.520 Section 314(a) checks mandatory")
    if sanctions_hit:
        raise ValueError("OFAC Sanctions Hit: Account opening blocked and assets frozen")
    client = ssm_client or boto3.client("ssm", region_name=AWS_REGION)
    param_name = "/ffiec/pillar08/cip/sanctions-314a"
    try:
        client.put_parameter(Name=param_name, Value=json.dumps({"ofac": True, "sec_314a": True}), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm", param_name))
        return {"screening_status": "CLEAR", "ofac_and_314a": True}
    except ClientError as exc:
        raise RuntimeError(f"Sanctions save error: {exc.response['Error']['Code']}") from exc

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
