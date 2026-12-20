# Topic: FFIEC CIP Account Definition & Regulatory Exemption Filter (ERISA / Public Entities)
# Keywords/Synonyms: CIP Exemptions, ERISA 1974, Check Cashing, Wire Transfer, Publicly Traded
# Cloud, Pillar & Subject: AWS | Pillar-08-CDD-KYC | Subject-04-FFIEC-CIP
# Linked Notes: Subject-04 -> Notes [1]

import json
import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.environ.get("EXPECTED_ACCOUNT_ID", "123456789012")
AWS_REGION = os.environ.get("AWS_REGION", "us-east-1")
CREATED_RESOURCES = []
EXEMPT_ACTIVITIES = {"ONE_TIME_WIRE", "CHECK_CASHING", "ACQUIRED_ACCOUNT", "ERISA_1974_PLAN", "DENIED_LOAN", "EXISTING_CUSTOMER", "GOV_AGENCY", "US_PUBLIC_COMPANY"}

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "FilterCIPAccountScope",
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
        raise PermissionError(f"Account lock mismatch: {account}")
    return account

def evaluate_cip_account_applicability(activity_type: str, existing_customer_reasonable_belief: bool = True, ssm_client=None):
    verify_account_lock()
    act = activity_type.upper()
    if act == "EXISTING_CUSTOMER" and not existing_customer_reasonable_belief:
        raise ValueError("FFIEC CIP Rule: Existing customer exemption invalid without reasonable belief of true identity")
    cip_required = act not in EXEMPT_ACTIVITIES
    client = ssm_client or boto3.client("ssm", region_name=AWS_REGION)
    param_name = "/ffiec/pillar08/cip/scope-filter"
    try:
        client.put_parameter(Name=param_name, Value=json.dumps({"activity": act, "cip_required": cip_required}), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm", param_name))
        return {"activity": act, "cip_required": cip_required}
    except ClientError as exc:
        raise RuntimeError(f"Scope filter error: {exc.response['Error']['Code']}") from exc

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
