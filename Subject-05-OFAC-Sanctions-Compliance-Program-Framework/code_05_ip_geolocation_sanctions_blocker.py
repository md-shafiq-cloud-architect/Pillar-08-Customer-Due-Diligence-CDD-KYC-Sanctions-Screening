# Topic: Comprehensive OFAC Embargoed Jurisdiction IP Geolocation Real-Time Blocker
# Keywords/Synonyms: IP Geolocation Blocking, Comprehensive Sanctions, Cuba, Iran, North Korea, Syria
# Cloud, Pillar & Subject: AWS | Pillar-08-CDD-KYC | Subject-05-OFAC-SCP
# Linked Notes: Subject-05 -> Notes [1]

import json
import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.environ.get("EXPECTED_ACCOUNT_ID", "123456789012")
AWS_REGION = os.environ.get("AWS_REGION", "us-east-1")
CREATED_RESOURCES = []
EMBARGOED_GEO_CODES = {"CU", "IR", "KP", "SY", "UA-43", "UA-14", "UA-09"}

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "EnforceIPGeoBlocking",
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
        raise PermissionError(f"Account lock failed: {account}")
    return account

def enforce_ip_geolocation_block(geo_code: str, vpn_bypass_detected: bool, ssm_client=None):
    verify_account_lock()
    if geo_code.upper() in EMBARGOED_GEO_CODES:
        raise ValueError(f"OFAC IP Geolocation Block: Access from sanctioned region {geo_code} denied")
    if vpn_bypass_detected:
        raise ValueError("OFAC Evasion Alert: Anomalous VPN/proxy masking sanctioned IP blocked")
    client = ssm_client or boto3.client("ssm", region_name=AWS_REGION)
    param_name = "/ofac/pillar08/ip-geo-guard"
    try:
        client.put_parameter(Name=param_name, Value=json.dumps({"geo": geo_code.upper(), "allowed": True}), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm", param_name))
        return {"geo_status": "ALLOWED", "region": geo_code.upper()}
    except ClientError as exc:
        raise RuntimeError(f"Geo guard error: {exc.response['Error']['Code']}") from exc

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
