# Topic: Applied-For TIN Exception & July 2025 All-Account Third-Party TIN Exemption Order
# Keywords/Synonyms: TIN Applied For, Third-Party TIN Exemption, July 2025 FinCEN Order, 31 CFR 1020.220(b)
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
            "Sid": "ManageTINExceptionsAnd2025Order",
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
        raise PermissionError(f"Rogue account rejected: {account}")
    return account

def validate_tin_collection_path(tin_mode: str, risk_based_procedure_active: bool, application_confirmed: bool, ssm_client=None):
    verify_account_lock()
    mode = tin_mode.upper()
    if mode == "THIRD_PARTY_SOURCE" and not risk_based_procedure_active:
        raise ValueError("July 2025 CIP Exemption Order Violation: Third-party TIN collection requires written risk-based CIP")
    if mode == "APPLIED_FOR" and not application_confirmed:
        raise ValueError("FFIEC CIP Rule: Applied-for TIN exception requires confirmed pending TIN application")
    if mode not in {"DIRECT_TIN", "THIRD_PARTY_SOURCE", "APPLIED_FOR"}:
        raise ValueError(f"Unsupported TIN collection path: {tin_mode}")
    client = ssm_client or boto3.client("ssm", region_name=AWS_REGION)
    param_name = "/ffiec/pillar08/cip/tin-path"
    try:
        client.put_parameter(Name=param_name, Value=json.dumps({"mode": mode}), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm", param_name))
        return {"tin_status": "COMPLIANT", "collection_path": mode}
    except ClientError as exc:
        raise RuntimeError(f"TIN path save error: {exc.response['Error']['Code']}") from exc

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
