# Topic: Sole Proprietorship Exclusion & Non-Profit Control-Prong-Only Guard (FinCEN Q21-Q23)
# Keywords/Synonyms: Sole Proprietorship, Non-Profit, Charity, Exclusion, Control Prong, Q21-Q23
# Cloud, Pillar & Subject: AWS | Pillar-08-CDD-KYC | Subject-03-FinCEN-CDD
# Linked Notes: Subject-03 -> Notes [2]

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
            "Sid": "ValidateEntityExclusions",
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
        raise PermissionError(f"Rogue account blocked: {account}")
    return account

def evaluate_entity_exclusion_rules(entity_category: str, control_person_collected: bool, ssm_client=None):
    verify_account_lock()
    cat = entity_category.upper()
    if cat in {"SOLE_PROPRIETORSHIP", "UNINCORPORATED_ASSOCIATION"}:
        result = {"cd_rule_applicable": False, "reason": "Not a separate legal entity"}
    elif cat in {"CHARITY", "NON_PROFIT"}:
        if not control_person_collected:
            raise ValueError("FinCEN Q23 Violation: Charities/Non-profits require Control Prong verification")
        result = {"cd_rule_applicable": True, "ownership_prong": "EXEMPT", "control_prong": "VERIFIED"}
    else:
        raise ValueError(f"Unsupported exclusion category: {entity_category}")
    client = ssm_client or boto3.client("ssm", region_name=AWS_REGION)
    param_name = "/fincen/pillar08/entity-exclusion"
    try:
        client.put_parameter(Name=param_name, Value=json.dumps(result), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm", param_name))
        return result
    except ClientError as exc:
        raise RuntimeError(f"Exclusion save error: {exc.response['Error']['Code']}") from exc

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
