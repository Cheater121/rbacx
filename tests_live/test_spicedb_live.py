"""Real SpiceDB gRPC schema and relationship lifecycle via Authzed SDK."""

import os
import uuid

from authzed.api.v1 import (
    InsecureClient,
    ObjectReference,
    Relationship,
    RelationshipUpdate,
    SubjectReference,
    WriteRelationshipsRequest,
    WriteSchemaRequest,
)

from rbacx.rebac.spicedb import SpiceDBChecker, SpiceDBConfig


def test_spicedb_real_permission_batch_and_revoke():
    endpoint = os.getenv("RBACX_LIVE_SPICEDB_ENDPOINT", "127.0.0.1:50051")
    token = os.getenv("RBACX_LIVE_SPICEDB_TOKEN", "rbacx-live-test-token")
    setup = InsecureClient(endpoint, token)
    setup.WriteSchema(
        WriteSchemaRequest(
            schema="""
                definition liveuser {}
                definition livedoc {
                    relation viewer: liveuser
                    permission view = viewer
                }
            """
        )
    )
    resource_id = uuid.uuid4().hex
    relation = Relationship(
        resource=ObjectReference(object_type="livedoc", object_id=resource_id),
        relation="viewer",
        subject=SubjectReference(object=ObjectReference(object_type="liveuser", object_id="alice")),
    )
    checker = SpiceDBChecker(
        SpiceDBConfig(
            endpoint=endpoint,
            token=token,
            insecure=True,
            prefer_fully_consistent=True,
            timeout_seconds=5,
        )
    )
    doc = f"livedoc:{resource_id}"
    assert checker.check("liveuser:alice", "view", doc) is False
    setup.WriteRelationships(
        WriteRelationshipsRequest(
            updates=[
                RelationshipUpdate(
                    operation=RelationshipUpdate.OPERATION_CREATE, relationship=relation
                )
            ]
        )
    )
    assert checker.check("liveuser:alice", "view", doc) is True
    assert checker.batch_check(
        [("liveuser:alice", "view", doc), ("liveuser:bob", "view", doc)]
    ) == [True, False]
    setup.WriteRelationships(
        WriteRelationshipsRequest(
            updates=[
                RelationshipUpdate(
                    operation=RelationshipUpdate.OPERATION_DELETE, relationship=relation
                )
            ]
        )
    )
    assert checker.check("liveuser:alice", "view", doc) is False
