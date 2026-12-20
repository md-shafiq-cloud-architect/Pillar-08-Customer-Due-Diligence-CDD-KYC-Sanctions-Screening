# Topic: Four Mandatory Pre-Opening CIP Customer Information Fields Gate (Name, DOB, Address, ID)
# Keywords/Synonyms: Four Mandatory Fields, Date of Birth, APO/FPO Address, Identification Number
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
            "Sid": "ValidateFourMandatoryCIPFields",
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

def validate_four_cip_fields(customer_type: str, name: str, dob: str, address: str, id_number: str, ssm_client=None):
    verify_account_lock()
    if not name or not address or not id_number:
        raise ValueError("31 CFR 1020.220 Violation: Name, address, and identification number mandatory before account opening")
    if customer_type.upper() == "INDIVIDUAL" and not dob:
        raise ValueError("31 CFR 1020.220 Violation: Date of birth mandatory for individual customers")
    client = ssm_client or boto3.client("ssm", region_name=AWS_REGION)
    param_name = "/ffiec/pillar08/cip/mandatory-fields"
    try:
        client.put_parameter(Name=param_name, Value=json.dumps({"type": customer_type.upper(), "fields_complete": True}), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm", param_name))
        return {"cip_collection": "COMPLETE", "customer_type": customer_type.upper()}
    except ClientError as exc:
        raise RuntimeError(f"CIP fields error: {exc.response['Error']['Code']}") from exc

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
