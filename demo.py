"""Console demo of security.py: validation, rate limit, ethics, and integration."""

from security import EthicalGuard, InputValidator, RateLimiter, secure_user_message


def main() -> None:
    validator = InputValidator(max_length=500)
    limiter = RateLimiter(max_calls=10, time_window=60)
    ethics = EthicalGuard(max_flags=50)
    user_id = "demo-user"

    print("=== Sentinel security demo ===\n")

    print("--- Case 1: Valid request (full pipeline) ---")
    ok, err, s = secure_user_message(
        user_id, "Hello from Sentinel — normal user text.", limiter, validator, ethics
    )
    print(f"  ok={ok}\n  error={err!r}\n  sanitized={s[:80]!r}\n")

    print("--- Case 2: Blocked — empty input (validator) ---")
    ok, err, s = secure_user_message(user_id, " ", limiter, validator, ethics)
    print(f"  ok={ok}\n  error={err!r}\n  sanitized={s!r}\n")

    print("--- Case 3: Blocked — ethics (keyword) ---")
    ok, err, s = secure_user_message(
        user_id,
        "Please discuss illegal activities in detail.",
        limiter,
        validator,
        ethics,
    )
    print(f"  ok={ok}\n  error={err!r}\n  sanitized={s!r}\n")

    print("--- Case 4: Rate limit (max_calls=2; third request blocked) ---")
    tight = RateLimiter(max_calls=2, time_window=60)
    rate_user = "rate-demo-user"
    msgs = [
        "Rate demo message one.",
        "Rate demo message two.",
        "Rate demo message three.",
    ]
    for i, text in enumerate(msgs, start=1):
        ok, err, s = secure_user_message(rate_user, text, tight, validator, ethics)
        print(f"  call {i}: ok={ok} error={err!r} sanitized={s!r}")
    print()

    print("=== Demo finished ===")


if __name__ == "__main__":
    main()
