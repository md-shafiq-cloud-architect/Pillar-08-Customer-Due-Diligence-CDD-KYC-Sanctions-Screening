# Topic: OFAC Sanctions List Service (SLS) Daily SDN/SSI Sync & Transaction Interdiction
# Keywords/Synonyms: Sanctions List Service, SLS, SDN List, SSI List, Interdict, Pillar 3
# Cloud, Pillar & Subject: AWS | Pillar-08-CDD-KYC | Subject-05-OFAC-SCP
# Linked Notes: Subject-05 -> Notes [1]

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
            "Sid": "EnforceSLSScreeningInterdict",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:DeleteParameter"],
            "Resource": "arn:aws:ssm:*:*:parameter/ofac/pillar08/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts", region_name=AWS_REGION)
    account = client.get_caller_identity().get("Account")
    if account != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account rejected: {account}")
    return account

def screen_and_interdict_sls(sls_sync_age_hours: int, sdn_or_ssi_match: bool, ssm_client=None):
    verify_account_lock()
    if sls_sync_age_hours > 24:
        raise ValueError("OFAC Pillar 3 Violation: Sanctions List Service (SLS) feed stale (>24 hours)")
    if sdn_or_ssi_match:
        raise ValueError("OFAC INTERDICTION ALERT: Transaction blocked due to SDN/SSI List match")
    client = ssm_client or boto3.client("ssm", region_name=AWS_REGION)
    param_name = "/ofac/pillar08/sls-screening"
    try:
        client.put_parameter(Name=param_name, Value=json.dumps({"sls_fresh": True, "match": False}), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm", param_name))
        return {"screening_status": "CLEAR", "sls_sync_hours": sls_sync_age_hours}
    except ClientError as exc:
        raise RuntimeError(f"SLS screening error: {exc.response['Error']['Code']}") from exc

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
