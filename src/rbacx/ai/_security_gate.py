"""Deterministic, caller-specified authorization acceptance tests for AI policies.

OpenAPI can describe authentication but cannot establish tenant boundaries,
ownership, or business role permissions. The trusted caller supplies expected
outcomes; neither the LLM nor the untrusted API schema chooses them.
"""

from copy import deepcopy
from dataclasses import dataclass, field
from typing import Any, Sequence

from rbacx.ai.exceptions import PolicyGenerationError
from rbacx.core.engine import Guard
from rbacx.core.model import Action, Context, Resource, Subject


@dataclass(frozen=True)
class SecurityCase:
    """One expected access decision, specified independently of the LLM.

    ``subject`` needs ``id`` and optionally ``roles`` and ``attrs``;
    ``resource`` needs ``type`` and optionally ``id`` and ``attrs``.
    ``context`` is a mapping of contextual attributes, not the ``attrs`` wrapper.
    ``allowed`` must be a bool, never a truthy value such as ``1``.
    """

    name: str
    subject: dict[str, Any]
    action: str
    resource: dict[str, Any]
    allowed: bool
    context: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class SecurityViolation:
    """A failed expectation; request attributes are deliberately omitted."""

    name: str
    expected: bool
    actual: bool | None
    reason: str | None = None


class PolicySecurityError(PolicyGenerationError):
    """A candidate policy failed explicit security cases and must not be used.

    ``failures`` contains case names and outcomes, not subject/resource data.
    """

    def __init__(self, failures: Sequence[SecurityViolation], message: str | None = None) -> None:
        self.failures = tuple(failures)
        super().__init__(message or f"Policy failed {len(self.failures)} security case(s)")


class SemanticSecurityGate:
    """Run authoritative, deterministic Guard decisions for trusted cases.

    Passing means only that the supplied finite suite passed, not that an LLM
    policy is generally safe. ReBAC and custom obligations requiring external
    providers cannot be modelled by this default self-contained Guard.
    """

    @staticmethod
    def prepare(cases: Sequence[SecurityCase] | None) -> tuple[SecurityCase, ...] | None:
        """Reject empty, duplicate or malformed suites, and snapshot caller data."""
        if cases is None:
            return None
        if not cases:
            raise ValueError("security_cases must contain at least one case")
        names: set[str] = set()
        copied: list[SecurityCase] = []
        for case in cases:
            if not isinstance(case, SecurityCase):
                raise TypeError("security_cases must contain SecurityCase objects")
            if not isinstance(case.name, str) or not case.name.strip():
                raise ValueError("security case name must be non-empty")
            if case.name in names:
                raise ValueError("security case names must be unique")
            names.add(case.name)
            if type(case.allowed) is not bool:
                raise ValueError("security case allowed must be a boolean")
            if not isinstance(case.action, str) or not case.action:
                raise ValueError("security case action must be a non-empty string")
            if (
                not isinstance(case.subject, dict)
                or not isinstance(case.subject.get("id"), str)
                or not case.subject["id"]
            ):
                raise ValueError("security case subject needs a non-empty id")
            if (
                not isinstance(case.resource, dict)
                or not isinstance(case.resource.get("type"), str)
                or not case.resource["type"]
            ):
                raise ValueError("security case resource needs a non-empty type")
            if case.resource.get("id") is not None and not isinstance(case.resource["id"], str):
                raise ValueError("security case resource id must be a string or None")
            roles = case.subject.get("roles", [])
            if not isinstance(roles, list) or not all(isinstance(role, str) for role in roles):
                raise ValueError("security case roles must be a list of strings")
            if not isinstance(case.subject.get("attrs", {}), dict):
                raise ValueError("security case subject attrs must be a mapping")
            if not isinstance(case.resource.get("attrs", {}), dict):
                raise ValueError("security case resource attrs must be a mapping")
            if not isinstance(case.context, dict):
                raise ValueError("security case context must be a mapping")
            copied.append(deepcopy(case))
        return tuple(copied)

    @staticmethod
    async def verify(policy: dict[str, Any], cases: Sequence[SecurityCase] | None) -> None:
        """Raise PolicySecurityError if ANY trusted expectation fails.

        Invalid policies and evaluation exceptions are errors even if a test
        expects denial; they never masquerade as a successful negative case.
        The gate does not run LLM calls and has no access to production caches.
        """
        prepared = SemanticSecurityGate.prepare(cases)
        if prepared is None:
            raise ValueError("security_cases must contain at least one case")
        try:
            # Match the default Guard mode (strict since 2.0). A gate
            # evaluating a different mode could reject otherwise valid
            # policies or approve permissions the runtime would deny.
            guard = Guard(policy)
        except Exception as exc:
            raise PolicySecurityError(
                (), "Security gate could not validate the candidate policy"
            ) from exc

        failures: list[SecurityViolation] = []
        for case in prepared:
            try:
                decision = await guard.evaluate_async(
                    Subject(
                        id=case.subject["id"],
                        roles=list(case.subject.get("roles", [])),
                        attrs=dict(case.subject.get("attrs", {})),
                    ),
                    Action(case.action),
                    Resource(
                        type=case.resource["type"],
                        id=case.resource.get("id"),
                        attrs=dict(case.resource.get("attrs", {})),
                    ),
                    Context(attrs=dict(case.context)),
                )
            except Exception:
                failures.append(
                    SecurityViolation(case.name, case.allowed, None, "evaluation_error")
                )
                continue
            if decision.allowed is not case.allowed:
                failures.append(
                    SecurityViolation(case.name, case.allowed, decision.allowed, decision.reason)
                )
        if failures:
            raise PolicySecurityError(failures)
