# Topic: Non-U.S. Person Passport, Alien Registration & Government Photo ID Validator
# Keywords/Synonyms: Non-U.S. Person, Passport Number, Alien Registration, Country of Issuance
# Cloud, Pillar & Subject: AWS | Pillar-08-CDD-KYC | Subject-04-FFIEC-CIP
# Linked Notes: Subject-04 -> Notes [1]

import json
import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.environ.get("EXPECTED_ACCOUNT_ID", "123456789012")
AWS_REGION = os.environ.get("AWS_REGION", "us-east-1")
CREATED_RESOURCES = []
ALLOWED_NON_US_IDS = {"PASSPORT", "ALIEN_REGISTRATION", "GOV_PHOTO_ID"}

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "ValidateNonUSPersonID",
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
        raise PermissionError(f"Account lock failed: {account}")
    return account

def validate_non_us_person_id(id_type: str, id_number: str, country_of_issuance: str, ssm_client=None):
    verify_account_lock()
    if id_type.upper() not in ALLOWED_NON_US_IDS:
        raise ValueError(f"31 CFR 1020.220 Violation: Invalid non-U.S. identification type {id_type}")
    if not id_number or not country_of_issuance:
        raise ValueError("31 CFR 1020.220 Violation: ID number and country of issuance mandatory for non-U.S. persons")
    client = ssm_client or boto3.client("ssm", region_name=AWS_REGION)
    param_name = "/ffiec/pillar08/cip/non-us-id"
    try:
        client.put_parameter(Name=param_name, Value=json.dumps({"id_type": id_type.upper(), "country": country_of_issuance.upper()}), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm", param_name))
        return {"non_us_cip": "VERIFIED", "issuing_country": country_of_issuance.upper()}
    except ClientError as exc:
        raise RuntimeError(f"Non-US ID error: {exc.response['Error']['Code']}") from exc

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
