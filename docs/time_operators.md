
# Time operators

> See also: [Types](types.md) for lax vs. strict type semantics of time operators.

Operators: `before`, `after`, `between`.

**RBACX 2.0 uses strict typing by default.** Timestamp literals in a JSON
policy may be ISO-8601 strings with an explicit timezone (`Z` or offset). Values
coming from `Context` or other request attributes must already be aware
`datetime` objects; strings or epoch numbers there cause a non-match. If you
cannot normalize application inputs yet, opt into legacy behavior using
`Guard(policy, strict_types=False)`.

In lax mode, the parser prefers `datetime.fromisoformat` (normalizing `Z` to
`+00:00`) and falls back to `dateutil.isoparse` if `rbacx[dates]` is installed.

Examples:
```text
{"before": [ {"attr":"context.now"}, "2025-12-31T23:59:59Z" ]}
{"between": [ {"attr":"context.now"}, ["2025-01-01T00:00:00Z","2025-12-31T23:59:59Z"] ]}
```
