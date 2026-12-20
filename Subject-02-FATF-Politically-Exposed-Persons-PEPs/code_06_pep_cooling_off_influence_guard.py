# Topic: Former PEP Cooling-Off Period (EU AMLR 18m / BFIU 12m) & Influence Guard
# Keywords/Synonyms: Former PEP, Cooling-off Period, EU AMLR 2024, BFIU 12 Months, Informal Influence
# Cloud, Pillar & Subject: AWS | Pillar-08-CDD-KYC | Subject-02-FATF-PEPs
# Linked Notes: Subject-02 -> Notes [2]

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
            "Sid": "TrackFormerPEPCoolingOff",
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

def evaluate_former_pep_status(months_since_left_office: int, informal_influence_active: bool, min_cooling_months: int = 18, ssm_client=None):
    verify_account_lock()
    retain_pep_edd = (months_since_left_office < min_cooling_months) or informal_influence_active
    if retain_pep_edd and months_since_left_office < 12:
        status_note = "MANDATORY_BFIU_12M_AND_EU_18M_EDD"
    elif retain_pep_edd:
        status_note = "RETAIN_EDD_COOLING_OFF_OR_INFLUENCE"
    else:
        status_note = "ELIGIBLE_FOR_RISK_BASED_DECLASSIFICATION"
    client = ssm_client or boto3.client("ssm", region_name=AWS_REGION)
    param_name = "/fatf/pillar08/pep/cooling-off"
    try:
        client.put_parameter(Name=param_name, Value=json.dumps({"retain_edd": retain_pep_edd}), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm", param_name))
        return {"retain_pep_edd": retain_pep_edd, "policy_status": status_note}
    except ClientError as exc:
        raise RuntimeError(f"Cooling-off save error: {exc.response['Error']['Code']}") from exc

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
