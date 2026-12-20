# Topic: Multi-Trustee and Legal Entity Trustee Beneficial Ownership Resolver (FinCEN Q19-Q20)
# Keywords/Synonyms: Trust Ownership, Co-Trustees, Legal Entity Trustee, Control Prong, Q19-Q20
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
            "Sid": "ResolveTrustBeneficialOwnership",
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

def resolve_trust_ownership_prongs(trustee_is_legal_entity: bool, one_trustee_verified: bool, natural_control_person_verified: bool, ssm_client=None):
    verify_account_lock()
    if not one_trustee_verified:
        raise ValueError("FinCEN Q19 Violation: At least one co-trustee or legal entity trustee must be verified")
    if trustee_is_legal_entity and not natural_control_person_verified:
        raise ValueError("FinCEN Q20 Violation: Natural person required under Control Prong when trustee is a legal entity")
    client = ssm_client or boto3.client("ssm", region_name=AWS_REGION)
    param_name = "/fincen/pillar08/trust-resolver"
    try:
        client.put_parameter(Name=param_name, Value=json.dumps({"entity_trustee": trustee_is_legal_entity, "control_natural": natural_control_person_verified}), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm", param_name))
        return {"trust_bo_status": "VERIFIED", "control_prong_natural_person": True}
    except ClientError as exc:
        raise RuntimeError(f"Trust resolver error: {exc.response['Error']['Code']}") from exc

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
