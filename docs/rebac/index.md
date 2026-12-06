# ReBAC Overview

RBACX supports relationship-based authorization via the `rel` policy condition and a pluggable `RelationshipChecker` port.

## Providers

* **Local ReBAC** (built-in; no extra)
* **OpenFGA** (optional extra) — Zanzibar-style relationship tuples and a `Check` API for testing whether a user has a relation to an object.
* **SpiceDB/Authzed** (optional extra) — open-source Zanzibar-inspired permissions database; models **relationships** (subject–relation–resource) and exposes permission/relationship checks.

## How it fits

* Use `rel` in policies to assert that the **subject** holds a given **relation** to the **resource** (e.g., `"owner"`, `"editor"`).
* Configure `Guard(..., relationship_checker=...)` with your chosen provider (local, OpenFGA, or SpiceDB/Authzed).
* **Fail-closed:** if no `RelationshipChecker` is configured, `rel` conditions evaluate to `false`.
* **Decision cache and revocations:** with a relationship checker and no ACL revision source, `Guard` does **not** reuse cross-request cache entries. If you explicitly provide `acl_revision=...` along with a cache, decisions are keyed by an authoritative revision and rechecked for revision changes before being returned. Misconfigured revision callbacks can undermine revocation safety; see [ReBAC ACL revisions](../caching.md#rebac-acl-revisions). External providers must manage their own consistency and caches.

See provider-specific pages for setup and examples.
