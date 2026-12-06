from rbacx.core.obligations import BasicObligationChecker


def _modern(effect: str, obligations=None):
    return {"allowed": effect == "permit", "effect": effect, "obligations": obligations or []}


def test_context_plain_dict_resolution_and_terms_accept_branch():
    """
    Exercise context resolution when `context` is a plain dict (no `.attrs`)
    and cover `require_terms_accept` success & failure.
    """
    chk = BasicObligationChecker()
    dec = _modern("permit", [{"on": "permit", "type": "require_terms_accept"}])

    ok_true, ch_true = chk.check(dec, {"tos_accepted": True})
    assert (ok_true, ch_true) == (True, None)

    ok_false, ch_false = chk.check(dec, {"tos_accepted": False})
    assert (ok_false, ch_false) == (False, "tos")


def test_obligation_with_invalid_on_value_is_ignored_and_baseline_is_returned():
    """
    Cover the `on` filter ignoring invalid values (not in {"permit","deny"}).
    Ensures we hit the final `return baseline_ok, None` for both effects.
    """
    chk = BasicObligationChecker()

    # Effect=permit, invalid `on` -> obligation ignored, baseline True
    dec_permit = _modern("permit", [{"on": "advice", "type": "require_mfa"}])
    ok_p, ch_p = chk.check(dec_permit, {"mfa": False})
    assert (ok_p, ch_p) == (True, None)

    # Effect=deny, invalid `on` -> obligation ignored, baseline False
    dec_deny = _modern("deny", [{"on": "advice", "type": "require_mfa"}])
    ok_d, ch_d = chk.check(dec_deny, {"mfa": False})
    assert (ok_d, ch_d) == (False, None)


def test_require_level_invalid_min_denies_even_for_elevated_auth_level():
    """An invalid min must not silently become zero and authorize the request."""
    chk = BasicObligationChecker()
    dec = _modern("permit", [{"on": "permit", "type": "require_level", "attrs": {"min": "NaN"}}])
    assert chk.check(dec, {"auth_level": 5}) == (False, "step_up")


def test_require_reauth_invalid_max_age_denies_even_when_fresh():
    """An invalid max_age must not silently become zero and authorize the request."""
    chk = BasicObligationChecker()
    dec = _modern(
        "permit", [{"on": "permit", "type": "require_reauth", "attrs": {"max_age": "oops"}}]
    )
    assert chk.check(dec, {"reauth_age_seconds": 0}) == (False, "reauth")


def test_consent_without_key_truthy_falsy_and_missing():
    """
    Covers consent branch when no 'attrs.key' is provided (lines 108-109):
    - truthy consent -> ok
    - falsy or missing consent -> (False, "consent")
    """
    chk = BasicObligationChecker()
    dec = _modern("permit", [{"on": "permit", "type": "require_consent"}])

    ok_true, ch_true = chk.check(dec, {"consent": True})
    assert (ok_true, ch_true) == (True, None)

    ok_false, ch_false = chk.check(dec, {"consent": False})
    assert (ok_false, ch_false) == (False, "consent")

    ok_missing, ch_missing = chk.check(dec, {})
    assert (ok_missing, ch_missing) == (False, "consent")
