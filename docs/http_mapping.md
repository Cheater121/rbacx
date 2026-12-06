# Mapping Decision reasons to HTTP responses

A common mapping when using RBACX in web apps:

| Decision / reason                         | HTTP code | Notes |
|-------------------------------------------|-----------|-------|
| `permit`                                  | 200/204   | Proceed |
| `explicit_deny`                           | 403 (optionally 401 for a verified authentication challenge) | Hard deny. An explicit `on: deny` / `http_challenge` on the winning rule may set `Decision.challenge` without changing the denial or running handlers. PEP must decide whether 401 and `WWW-Authenticate` are appropriate. |
| `no_match` / `no_match_policy`            | 403       | Deny-by-default |
| `condition_mismatch`                      | 403       | Policy matched but condition evaluated to False |
| `condition_type_mismatch`                 | 500       | Authoring/data issue; investigate |
| `condition_depth_exceeded`                | 500       | Condition nesting exceeded depth limit; policy authoring issue |
| `obligation_failed`                       | 403 (or 401 if an auth challenge) | Permit was gated by obligations (e.g., MFA) and they were not fulfilled or failed verification. If the decision includes a `challenge` tied to authentication, you MAY return 401 and include the appropriate challenge header; otherwise return 403. |
| `action_mismatch`                         | 403       | Rule exists but does not cover the action |
| `resource_mismatch`                       | 404/403   | Prefer 404 for resource hiding; otherwise 403 |

> See OWASP guidance on logging and monitoring for how to record failures without leaking sensitive info.
