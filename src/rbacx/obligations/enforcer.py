import copy
from typing import Any

# Bound *new allocations*, not existing list indexes. Prevents malicious specs
# such as "items[2000000]" from allocating millions of placeholder objects.
_MAX_LIST_GROWTH = 1024


def _ensure_list_size(lst: list, idx: int) -> None:
    """Grow a list with empty dicts until it has at least `idx + 1` items."""
    while len(lst) <= idx:
        lst.append({})


def _set_by_path(obj: Any, path: str, value: Any, *, strict: bool = False) -> None:
    """
    Set a nested value by a dotted path with optional list indices.
    Examples:
      - "user.email"
      - "items[0].price"
    Notes:
      - Invalid paths are no-ops by default for backwards compatibility.
      - In strict mode, invalid paths raise ValueError; audit logging uses
        this mode so it can suppress the entire environment on failure.
      - At most 1024 new list entries may be allocated per indexed segment.
    """
    if strict and (not isinstance(path, str) or not path or "" in path.split(".")):
        raise ValueError("Invalid redaction field path")
    parts = str(path).split(".")
    cur = obj
    for i, p in enumerate(parts):
        is_last = i == len(parts) - 1
        if strict and (
            p.startswith("[") or ("[" in p and not p.endswith("]")) or ("]" in p and "[" not in p)
        ):
            raise ValueError("Invalid redaction field path")

        # List segment like "items[3]"
        if "[" in p and p.endswith("]"):
            key, idx_str = p.split("[", 1)
            try:
                idx = int(idx_str[:-1])  # strip closing "]"
            except (TypeError, ValueError):
                if strict:
                    raise ValueError("Invalid redaction list index") from None
                return

            if not isinstance(cur, dict):
                if strict:
                    raise ValueError("Invalid redaction path container")
                return

            existing = cur.get(key)
            lst = existing if isinstance(existing, list) else []
            if idx < 0 or idx - len(lst) >= _MAX_LIST_GROWTH:
                if strict:
                    raise ValueError("Redaction list index out of bounds")
                return
            if not isinstance(existing, list):
                cur[key] = lst
            _ensure_list_size(lst, idx)

            if is_last:
                lst[idx] = value
                return

            if not isinstance(lst[idx], dict):
                if strict:
                    raise ValueError("Invalid redaction path container")
                lst[idx] = {}
            cur = lst[idx]
            continue

        # Dict segment like "user" or final scalar like "email"
        if not isinstance(cur, dict):
            if strict:
                raise ValueError("Invalid redaction path container")
            return  # cannot create keys on a non-dict container

        if is_last:
            cur[p] = value
            return

        if p not in cur:
            cur[p] = {}
        elif not isinstance(cur[p], dict):
            if strict:
                raise ValueError("Invalid redaction path container")
            cur[p] = {}
        cur = cur[p]


def apply_obligations(
    payload: dict[str, Any],
    obligations: list[dict[str, Any]] | None,
    *,
    in_place: bool = False,
    strict: bool = False,
) -> dict[str, Any]:
    """
    Apply masking/redaction obligations to a payload.

    Semantics:
      - By default (in_place=False): return a DEEP-COPIED payload with changes applied.
        The original `payload` is NOT mutated (uses `copy.deepcopy`).
      - If in_place=True: mutate `payload` directly and return the same reference.

    Supported obligation shapes:
      - {"type": "mask_fields", "placeholder": "***", "fields": ["user.email", "items[0].price"]}
      - {"type": "redact_fields", "fields": ["user.name"]}

    Unknown obligation types are ignored in legacy mode. With ``strict=True``,
    malformed obligations and invalid field paths raise ValueError. Audit
    logging opts in to strict mode and suppresses env when redaction fails.
    """
    # Use deep copy by default so nested structures are independent from the source.
    out = payload if in_place else copy.deepcopy(payload)

    for ob in obligations or []:
        if strict and (not isinstance(ob, dict) or not isinstance(ob.get("fields"), list)):
            raise ValueError("Invalid redaction specification")
        t = ob.get("type")
        if t == "mask_fields":
            placeholder = ob.get("placeholder", "***")
            for path in ob.get("fields", []) or []:
                _set_by_path(out, path, placeholder, strict=strict)
        elif t == "redact_fields":
            for path in ob.get("fields", []) or []:
                _set_by_path(out, path, "[REDACTED]", strict=strict)
        else:
            if strict:
                raise ValueError("Unknown redaction specification")
            # Unknown obligation type: intentionally ignore in legacy mode.
            continue

    return out
