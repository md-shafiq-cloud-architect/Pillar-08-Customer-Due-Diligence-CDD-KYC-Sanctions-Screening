# Topic: Independent Multi-Business CTR Non-Aggregation & Part 1 Beneficiary Filter (Q32-Q33)
# Keywords/Synonyms: CTR Aggregation, Currency Transaction Report, FIN-2012-G001, Part 1, Q32-Q33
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
            "Sid": "ValidateCTRAggregationRules",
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
        raise PermissionError(f"Account lock mismatch: {account}")
    return account

def evaluate_ctr_aggregation_and_part1(entities_operated_independently: bool, force_aggregated: bool, tx_on_behalf_of_owner: bool, owner_listed_part1: bool, ssm_client=None):
    verify_account_lock()
    if entities_operated_independently and force_aggregated:
        raise ValueError("FinCEN Q32 Violation: Independently operated businesses with common owner must not be CTR-aggregated")
    if not tx_on_behalf_of_owner and owner_listed_part1:
        raise ValueError("FinCEN Q33 Violation: Do not list beneficial owner in CTR Part 1 unless transaction is on their behalf")
    client = ssm_client or boto3.client("ssm", region_name=AWS_REGION)
    param_name = "/fincen/pillar08/ctr-rules"
    try:
        client.put_parameter(Name=param_name, Value=json.dumps({"independent": entities_operated_independently}), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm", param_name))
        return {"ctr_compliance": "VERIFIED", "part1_accurate": True}
    except ClientError as exc:
        raise RuntimeError(f"CTR rule save error: {exc.response['Error']['Code']}") from exc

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
