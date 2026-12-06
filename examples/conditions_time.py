from datetime import datetime, timedelta, timezone

from rbacx import Action, Context, Guard, Resource, Subject


def main() -> None:
    now = datetime.now(timezone.utc)
    policy = {
        "rules": [
            {
                "id": "within",
                "effect": "permit",
                "actions": ["read"],
                "resource": {"type": "doc"},
                "condition": {
                    "between": [
                        {"attr": "context.when"},
                        [now.isoformat(), (now + timedelta(hours=1)).isoformat()],
                    ]
                },
            }
        ]
    }
    # Strict Types (RBACX 2.0.0): policy timestamps are ISO-8601 literals,
    # request attributes must be timezone-aware datetime objects.
    g = Guard(policy)
    d = g.evaluate_sync(
        subject=Subject(id="u"),
        action=Action("read"),
        resource=Resource(type="doc"),
        context=Context(attrs={"when": now}),
    )
    print(d.allowed, d.reason)  # True, matched


if __name__ == "__main__":
    main()
