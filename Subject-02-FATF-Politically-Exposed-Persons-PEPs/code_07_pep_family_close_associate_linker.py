# Topic: PEP Family Members and Close Associates Inherited Risk Linker
# Keywords/Synonyms: Family Members, Close Associates, Inherited PEP Status, Rec 12
# Cloud, Pillar & Subject: AWS | Pillar-08-CDD-KYC | Subject-02-FATF-PEPs
# Linked Notes: Subject-02 -> Notes [1, 2]

import json
import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.environ.get("EXPECTED_ACCOUNT_ID", "123456789012")
AWS_REGION = os.environ.get("AWS_REGION", "us-east-1")
CREATED_RESOURCES = []
VALID_RELATIONS = {"SPOUSE", "CHILD", "PARENT", "SIBLING", "BUSINESS_PARTNER", "POLITICAL_ASSOCIATE"}

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "LinkPEPAssociates",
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
        raise PermissionError(f"Account check failed: {account}")
    return account

def link_family_or_associate(relation_type: str, primary_pep_type: str, edd_inherited: bool, ssm_client=None):
    verify_account_lock()
    if relation_type.upper() not in VALID_RELATIONS:
        raise ValueError(f"Unrecognized PEP relationship type: {relation_type}")
    if primary_pep_type.upper() == "FOREIGN_PEP" and not edd_inherited:
        raise ValueError("FATF Rec 12 Violation: Family/associate of Foreign PEP must inherit Foreign PEP EDD")
    client = ssm_client or boto3.client("ssm", region_name=AWS_REGION)
    param_name = "/fatf/pillar08/pep/associate-link"
    try:
        client.put_parameter(Name=param_name, Value=json.dumps({"relation": relation_type.upper()}), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm", param_name))
        return {"inherited_pep_type": primary_pep_type.upper(), "edd_enforced": edd_inherited}
    except ClientError as exc:
        raise RuntimeError(f"Associate link error: {exc.response['Error']['Code']}") from exc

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
