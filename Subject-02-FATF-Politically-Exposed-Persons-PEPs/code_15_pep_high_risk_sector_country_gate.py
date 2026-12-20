# Topic: Annex 1 High-Risk Sector (Defense/Extractive/Casino) & Non-UNCAC Country Gate
# Keywords/Synonyms: High-Risk Sectors, Defense, Extractive, UNCAC, OECD Anti-Bribery, Annex 1
# Cloud, Pillar & Subject: AWS | Pillar-08-CDD-KYC | Subject-02-FATF-PEPs
# Linked Notes: Subject-02 -> Notes [2, 3]

import json
import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.environ.get("EXPECTED_ACCOUNT_ID", "123456789012")
AWS_REGION = os.environ.get("AWS_REGION", "us-east-1")
CREATED_RESOURCES = []
CORRUPTION_PRONE_SECTORS = {"DEFENSE", "EXTRACTIVE_MINING", "PUBLIC_PROCUREMENT", "CASINO_GAMBLING", "LUXURY_REAL_ESTATE"}

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "EnforceHighRiskSectorCountryGate",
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

def evaluate_pep_sector_country_risk(sector: str, uncac_signatory: bool, enhanced_monitoring_active: bool, ssm_client=None):
    verify_account_lock()
    high_risk = sector.upper() in CORRUPTION_PRONE_SECTORS or not uncac_signatory
    if high_risk and not enhanced_monitoring_active:
        raise ValueError(f"Annex 1 Block: High-risk sector ({sector}) or non-UNCAC jurisdiction requires active EDD")
    client = ssm_client or boto3.client("ssm", region_name=AWS_REGION)
    param_name = "/fatf/pillar08/pep/sector-country"
    try:
        client.put_parameter(Name=param_name, Value=json.dumps({"sector": sector.upper(), "edd": enhanced_monitoring_active}), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm", param_name))
        return {"sector_country_gate": "APPROVED", "enhanced_monitoring": enhanced_monitoring_active}
    except ClientError as exc:
        raise RuntimeError(f"Sector gate save error: {exc.response['Error']['Code']}") from exc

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
