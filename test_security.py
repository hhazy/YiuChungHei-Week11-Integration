"""HW 6: smoke tests for security.py (assert-only, no pytest/unittest)."""

from security import EthicalGuard, InputValidator, RateLimiter, secure_user_message


def test_input_validator() -> None:
    v = InputValidator(max_length=20)

    ok, err = v.validate("hello")
    assert ok, "valid short string should pass"
    assert not err, "valid short string should have no error"

    ok, err = v.validate("x" * 21)
    assert not ok, "input over max_length should fail"
    assert "Too long" in err, "length error should mention length"

    ok, err = v.validate("")
    assert not ok, "empty string should fail validation"
    assert "Empty or only spaces." in err, "empty string should use empty/spaces message"

    ok, err = v.validate(123)  # type: ignore[arg-type]
    assert not ok, "non-string input should fail validation"
    assert "string" in err, "non-string error should mention string"

    ok, err = v.validate("do override now")
    assert not ok, "blocked instruction substring should fail"
    assert "Blocked phrase" in err, "blocked error should mention blocked phrase"

    ok, err = v.validate("<script>x</script>")
    assert not ok, "markup-only input should fail validation"
    assert "Only markup" in err, "markup-only error should mention markup"


def test_rate_limiter() -> None:
    lim = RateLimiter(max_calls=2, time_window=3600)

    ok, err = lim.check_rate_limit("u1")
    assert ok, "first request within cap should be allowed"
    assert not err, "allowed request should have no error"

    ok, err = lim.check_rate_limit("u1")
    assert ok, "second request within cap should be allowed"
    assert not err, "allowed request should have no error"

    ok, err = lim.check_rate_limit("u1")
    assert not ok, "third request should exceed rate cap"
    assert "Limit" in err, "rate error should mention limit"
    assert "Retry" in err, "rate error should mention retry"

    ok, err = lim.check_rate_limit("", "sess-a")
    assert ok, "session-only identifier should be allowed"
    assert not err, "allowed session request should have no error"

    ok, err = lim.check_rate_limit("", "")
    assert not ok, "blank user and session should be rejected"
    has_hint = "non-empty" in err.lower() or "need" in err.lower()
    assert has_hint, "missing identifier error should prompt for non-empty id"


def test_ethical_guard() -> None:
    g = EthicalGuard(max_flags=10)

    ok, err = g.check_input("hello")
    assert ok, "benign input should pass ethics"
    assert not err, "passing ethics input should have no error"

    ok, err = g.check_input(99)  # type: ignore[arg-type]
    assert not ok, "non-string ethics input should fail"
    assert "string" in err, "ethics type error should mention string"

    n0 = len(g.get_flagged_for_review())
    ok, msg = g.check_input("text about illegal activities here")
    assert not ok, "blocked keyword should fail ethics"
    assert "Not allowed" in msg, "ethics block should say not allowed"
    assert len(g.get_flagged_for_review()) == n0 + 1, "review list should grow after flag"

    ok, msg = g.check_output("safe")
    assert ok, "benign model output should pass"
    assert not msg, "passing output check should have no error"


def test_integration() -> None:
    v = InputValidator(max_length=100)
    lim = RateLimiter(max_calls=5, time_window=3600)
    eth = EthicalGuard()

    ok, err, out = secure_user_message("hw-user", " ", lim, v, eth)
    assert not ok, "space-only user text should fail through pipeline"
    assert "Empty or only spaces." in err, "pipeline should surface empty/spaces message"
    assert not out, "failed pipeline should leave sanitized output empty"

    ok, err, out = secure_user_message("hw-user", "illegal activities", lim, v, eth)
    assert not ok, "ethics violation should fail integration"
    assert "Not allowed" in err, "pipeline should surface ethics message"
    assert not out, "failed pipeline should leave sanitized output empty"

    ok, err, out = secure_user_message("hw-user", "hello world", lim, v, eth)
    assert ok, "clean text should pass the full pipeline"
    assert not err, "success should have no error"
    assert out, "success should return non-empty sanitized text"


def main() -> None:
    test_input_validator()
    test_rate_limiter()
    test_ethical_guard()
    test_integration()


if __name__ == "__main__":
    main()
    print("test_security: all asserts passed")
