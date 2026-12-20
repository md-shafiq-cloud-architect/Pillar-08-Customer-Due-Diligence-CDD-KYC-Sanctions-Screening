# Topic: U.S. Public Exchange Exemption vs Foreign Exchange & Commercial SOE Gate (Q24-Q28)
# Keywords/Synonyms: NYSE, NASDAQ, Foreign Exchange, State-Owned Enterprise, SOE, Q24-Q28
# Cloud, Pillar & Subject: AWS | Pillar-08-CDD-KYC | Subject-03-FinCEN-CDD
# Linked Notes: Subject-03 -> Notes [2]

import json
import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.environ.get("EXPECTED_ACCOUNT_ID", "123456789012")
AWS_REGION = os.environ.get("AWS_REGION", "us-east-1")
CREATED_RESOURCES = []
US_EXEMPT_EXCHANGES = {"NYSE", "NYSE_AMERICAN", "NASDAQ"}

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "EnforceExchangeAndSOEGate",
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
        raise PermissionError(f"Unauthorized account blocked: {account}")
    return account

def evaluate_exchange_and_soe_status(exchange_code: str, is_commercial_soe: bool, bo_collected: bool, ssm_client=None):
    verify_account_lock()
    if is_commercial_soe and not bo_collected:
        raise ValueError("FinCEN Q28 Violation: Commercial State-Owned Enterprises (SOEs) are not exempt from BO collection")
    if exchange_code.upper() not in US_EXEMPT_EXCHANGES and not bo_collected:
        raise ValueError("FinCEN Q24/Q25 Violation: Foreign-listed entities are not exempt; BO verification required")
    client = ssm_client or boto3.client("ssm", region_name=AWS_REGION)
    param_name = "/fincen/pillar08/exchange-soe-gate"
    try:
        client.put_parameter(Name=param_name, Value=json.dumps({"exchange": exchange_code.upper(), "soe": is_commercial_soe}), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm", param_name))
        return {"gate_status": "COMPLIANT", "exchange": exchange_code.upper()}
    except ClientError as exc:
        raise RuntimeError(f"Exchange gate error: {exc.response['Error']['Code']}") from exc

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
