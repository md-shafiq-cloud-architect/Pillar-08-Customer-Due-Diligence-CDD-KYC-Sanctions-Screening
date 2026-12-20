# Topic: Property & Casualty Insurance Premium Finance Loan CIP Exemption (FinCEN Oct 5, 2020 Order)
# Keywords/Synonyms: Premium Finance Loan, Property and Casualty Insurance, Oct 5 2020 Order, Page 8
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
            "Sid": "AuditPremiumFinanceExemption",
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

def verify_premium_finance_exemption(is_property_casualty_loan: bool, direct_insurer_remittance: bool, cash_refund_to_borrower: bool, ssm_client=None):
    verify_account_lock()
    if not is_property_casualty_loan or not direct_insurer_remittance or cash_refund_to_borrower:
        raise ValueError("FinCEN Oct 5, 2020 Order Violation: P&C premium finance exemption requires direct insurer payout and zero cash refund")
    client = ssm_client or boto3.client("ssm", region_name=AWS_REGION)
    param_name = "/ffiec/pillar08/cip/premium-finance"
    try:
        client.put_parameter(Name=param_name, Value=json.dumps({"exempt": True, "order": "FINCEN_2020_10_05"}), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm", param_name))
        return {"premium_finance_cip": "EXEMPT_COMPLIANT"}
    except ClientError as exc:
        raise RuntimeError(f"Premium finance error: {exc.response['Error']['Code']}") from exc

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
