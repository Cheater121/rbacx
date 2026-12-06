"""S3-compatible real HTTP operations using Adobe S3Mock and boto3."""

import json
import os
import uuid

import boto3
from botocore.config import Config

from rbacx.store.s3_store import S3PolicySource


def test_s3_real_policy_loading_and_etag_change():
    endpoint = os.getenv("RBACX_LIVE_S3_ENDPOINT", "http://127.0.0.1:9090")
    client = boto3.client(
        "s3",
        endpoint_url=endpoint,
        region_name="us-east-1",
        aws_access_key_id="rbacx",
        aws_secret_access_key="rbacx",
        config=Config(s3={"addressing_style": "path"}, retries={"max_attempts": 2}),
    )
    bucket = f"rbacx-live-{uuid.uuid4().hex[:18]}"
    key = "rules/policy.json"
    client.create_bucket(Bucket=bucket)
    source = S3PolicySource(f"s3://{bucket}/{key}", client=client)
    policy_v1 = {
        "rules": [
            {"id": "allow", "effect": "permit", "actions": ["read"], "resource": {"type": "doc"}}
        ]
    }
    policy_v2 = {
        "rules": [
            {"id": "block", "effect": "deny", "actions": ["read"], "resource": {"type": "doc"}}
        ]
    }
    try:
        client.put_object(
            Bucket=bucket,
            Key=key,
            Body=json.dumps(policy_v1).encode(),
            ContentType="application/json",
        )
        etag_v1 = source.etag()
        assert etag_v1 is not None and etag_v1.startswith("etag:")
        assert source.load() == policy_v1
        client.put_object(
            Bucket=bucket,
            Key=key,
            Body=json.dumps(policy_v2).encode(),
            ContentType="application/json",
        )
        etag_v2 = source.etag()
        assert etag_v2 is not None and etag_v2 != etag_v1
        assert source.load() == policy_v2
    finally:
        client.delete_object(Bucket=bucket, Key=key)
        client.delete_bucket(Bucket=bucket)
        client.close()
