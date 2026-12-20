# Topic: Equipment Finance & Leasing Direct-Vendor Zero-Cash-Refund Exemption (Q30-Q31)
# Keywords/Synonyms: Equipment Finance, Leasing Exemption, Direct Vendor Payment, Zero Refund, Q30-Q31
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
            "Sid": "AuditEquipmentLeaseExemption",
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

def verify_equipment_finance_exemption(paid_directly_to_vendor: bool, cash_refund_possible: bool, sar_monitoring_active: bool, ssm_client=None):
    verify_account_lock()
    if not paid_directly_to_vendor or cash_refund_possible:
        raise ValueError("FinCEN Q31 Violation: Equipment lease exemption requires direct vendor payout and zero cash refund")
    if not sar_monitoring_active:
        raise ValueError("AML Obligation: Ongoing SAR monitoring remains mandatory even for exempt equipment leases")
    client = ssm_client or boto3.client("ssm", region_name=AWS_REGION)
    param_name = "/fincen/pillar08/equipment-lease"
    try:
        client.put_parameter(Name=param_name, Value=json.dumps({"exempt": True, "sar_active": True}), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm", param_name))
        return {"equipment_lease_status": "EXEMPT_VERIFIED", "sar_monitoring": True}
    except ClientError as exc:
        raise RuntimeError(f"Equipment lease save error: {exc.response['Error']['Code']}") from exc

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
