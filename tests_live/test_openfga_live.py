"""Real OpenFGA HTTP authorization: store, model, tuple, check and revoke."""

import os
import uuid

import httpx

from rbacx.rebac.openfga import OpenFGAChecker, OpenFGAConfig


def test_openfga_real_grant_batch_and_revoke():
    base = os.getenv("RBACX_LIVE_OPENFGA_URL", "http://127.0.0.1:8080").rstrip("/")
    name = f"rbacx-live-{uuid.uuid4().hex[:12]}"
    with httpx.Client(timeout=10) as http:
        response = http.post(f"{base}/stores", json={"name": name})
        response.raise_for_status()
        store_id = response.json()["id"]
        response = http.post(
            f"{base}/stores/{store_id}/authorization-models",
            json={
                "schema_version": "1.1",
                "type_definitions": [
                    {"type": "user"},
                    {
                        "type": "document",
                        "relations": {"viewer": {"this": {}}},
                        "metadata": {
                            "relations": {
                                "viewer": {"directly_related_user_types": [{"type": "user"}]}
                            }
                        },
                    },
                ],
            },
        )
        response.raise_for_status()
        model_id = response.json()["authorization_model_id"]
        config = OpenFGAConfig(
            api_url=base, store_id=store_id, authorization_model_id=model_id, timeout_seconds=5
        )
        checker = OpenFGAChecker(config, client=http)
        object_id = f"document:{uuid.uuid4().hex}"
        relation = ("user:alice", "viewer", object_id)
        assert checker.check(*relation) is False
        response = http.post(
            f"{base}/stores/{store_id}/write",
            json={
                "authorization_model_id": model_id,
                "writes": {
                    "tuple_keys": [
                        {"user": relation[0], "relation": relation[1], "object": relation[2]}
                    ]
                },
            },
        )
        response.raise_for_status()
        assert checker.check(*relation) is True
        assert checker.check("user:bob", "viewer", object_id) is False
        assert checker.batch_check([relation, ("user:bob", "viewer", object_id)]) == [
            True,
            False,
        ]
        response = http.post(
            f"{base}/stores/{store_id}/write",
            json={
                "authorization_model_id": model_id,
                "deletes": {
                    "tuple_keys": [
                        {"user": relation[0], "relation": relation[1], "object": relation[2]}
                    ]
                },
            },
        )
        response.raise_for_status()
        assert checker.check(*relation) is False
