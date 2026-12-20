# Topic: Anti-Discrimination Law Alignment & Function-Based PEP Screening Guard
# Keywords/Synonyms: Anti-Discrimination Laws, Public Function Basis, Objective Screening, Rec 12
# Cloud, Pillar & Subject: AWS | Pillar-08-CDD-KYC | Subject-02-FATF-PEPs
# Linked Notes: Subject-02 -> Notes [3]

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
            "Sid": "AuditNonDiscriminatoryPEP",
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
        raise PermissionError(f"Rogue account blocked: {account}")
    return account

def validate_objective_pep_criteria(based_on_public_function: bool, protected_trait_bias: bool, ssm_client=None):
    verify_account_lock()
    if protected_trait_bias or not based_on_public_function:
        raise ValueError("Anti-Discrimination Violation: PEP screening must rely strictly on prominent public function")
    client = ssm_client or boto3.client("ssm", region_name=AWS_REGION)
    param_name = "/fatf/pillar08/pep/anti-discrimination"
    try:
        client.put_parameter(Name=param_name, Value=json.dumps({"objective_function_based": True}), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm", param_name))
        return {"legal_alignment": "ANTI_DISCRIMINATION_COMPLIANT"}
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
