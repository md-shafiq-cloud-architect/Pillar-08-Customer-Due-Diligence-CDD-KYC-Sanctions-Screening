# Topic: FinCEN FIN-2026-R001 Exceptive Relief for Subsequent Legal Entity Accounts
# Keywords/Synonyms: FIN-2026-R001, Exceptive Relief, Multiple Accounts, May 2026 FAQs
# Cloud, Pillar & Subject: AWS | Pillar-08-CDD-KYC | Subject-03-FinCEN-CDD
# Linked Notes: Subject-03 -> Notes [1]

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
            "Sid": "ManageFIN2026R001Relief",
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
        raise PermissionError(f"Account lock failed: {account}")
    return account

def evaluate_subsequent_account_bo_requirement(is_first_account: bool, reliability_doubt: bool, ongoing_cdd_risk_trigger: bool, re_verified: bool, ssm_client=None):
    verify_account_lock()
    must_verify = is_first_account or reliability_doubt or ongoing_cdd_risk_trigger
    if must_verify and not re_verified:
        raise ValueError("FIN-2026-R001 Rule: BO verification mandatory on initial opening, reliability doubt, or risk trigger")
    decision = "RE_VERIFIED" if must_verify else "EXEMPT_UNDER_FIN_2026_R001"
    client = ssm_client or boto3.client("ssm", region_name=AWS_REGION)
    param_name = "/fincen/pillar08/fin-2026-r001"
    try:
        client.put_parameter(Name=param_name, Value=json.dumps({"decision": decision}), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm", param_name))
        return {"bo_action": decision, "relief_order": "FIN-2026-R001"}
    except ClientError as exc:
        raise RuntimeError(f"Relief audit error: {exc.response['Error']['Code']}") from exc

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
