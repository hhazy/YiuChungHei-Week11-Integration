# Sentinel — Security Module

This document describes the **security layer** in `security.py`: what it protects, how it fits into a request flow, and how to use it safely.

---

## 1. System overview

**Problem.** User-facing systems accept untrusted text. Without guards, that leads to oversized or malformed input, basic injection-style wording in prompts, runaway usage, and content that should not be processed or echoed.

**Workflow.** A typical user message path is:

1. **Rate limit** — Is this user (or session) within the allowed request count for the current time window?
2. **Validate** — Is the string well-formed, within length limits, and free of simple “instruction override” substrings and dangerous markup-only payloads?
3. **Ethics** — Does the text match blocked keywords or a small self-harm regex?
4. **Sanitise** — If all checks pass, return **sanitised** text (stripped, NUL removed, obvious `<script>` / `<style>` blocks and `javascript:` URLs removed) for downstream use.

**Key components**

| Component | Role |
|-----------|------|
| `InputValidator` | Length, empty/whitespace, control characters, substring blocklist, markup-only rejection; `sanitize()` for safe text. |
| `RateLimiter` | In-memory sliding window of timestamps per key (`user_id`, `session_id`, or combined). |
| `EthicalGuard` | Keyword list + one regex on input and on model output; in-memory `flags` for review via `get_flagged_for_review()`. |
| `secure_user_message()` | Runs rate limit → validate → ethics on **input**; returns `(ok, error, sanitized)`; sanitizes only when `ok` is true. |

---

## 2. Threat model

**In scope (mitigations are intentional, but not complete):**

- Very large or empty/noise inputs.
- Trivial prompt-injection style phrases (fixed English substrings).
- Basic HTML/script/style noise and `javascript:` in user text.
- High request volume from a single identified client (per in-memory key).
- Obvious blocked topics/phrases and a narrow regex for self-harm wording.

**Out of scope / assumptions:**

- **Identity:** The caller supplies `user_id` / `session_id`. There is no authentication; a caller can lie about identity unless you bind these values to a real session server-side.
- **Multi-process / multi-host:** Limits and ethics flags live **in process memory** only; they are not shared across workers or machines.
- **Determined attackers:** Unicode tricks, homoglyphs, split phrases, images/PDFs, and model-level jailbreaks are not fully addressed by substring checks.
- **Output path:** `secure_user_message` does **not** call `EthicalGuard.check_output`; the application must check model responses separately if required.
- **Confidentiality:** This module does not encrypt data or manage secrets.

---

## 3. Security measures implemented

- **Input validation:** Type check, max length, strip-empty rule, disallowed control characters, lowercase substring checks against a small blocklist (`system:`, `assistant:`, `override`, etc.), and rejection when content is only removable markup/scripts.
- **Sanitisation:** NUL removal, removal of `<script>…</script>` and `<style>…</style>` (case-insensitive, dotall), stripping of leading `javascript:` (case-insensitive), then `.strip()`.
- **Rate limiting:** Sliding window; default constructor values are **10** calls per **60** seconds per key; oldest timestamps expire from the window automatically.
- **Ethics filtering:** Case-insensitive substring match against a fixed `keywords` list plus `\bkill yourself\b` (case-insensitive); blocked hits append a small dict (`t`, `direction`, `note`, `excerpt`) to `flags`, capped at `max_flags`.

---

## 4. How to use the security module

**Imports**

```python
from security import InputValidator, RateLimiter, EthicalGuard, secure_user_message
```

**Construction**

```python
validator = InputValidator(max_length=1000)  # override max_length as needed
limiter = RateLimiter(max_calls=10, time_window=60)
ethics = EthicalGuard(max_flags=100)
```

**Integrated user message (recommended for inbound text)**

```python
ok, err, sanitized = secure_user_message(
    "user-123",
    raw_text,
    limiter,
    validator,
    ethics,
    session_id=None,  # optional; combined key when both user_id and session_id are set
)
if ok:
    # pass `sanitized` to your pipeline
    ...
else:
    # show or log `err` according to your app policy
    ...
```

**Direct use of pieces**

- `validator.validate(text)` → `(bool, str)`; on success, use `validator.sanitize(text)` before storing or forwarding.
- `limiter.check_rate_limit(user_id, session_id=None)` → `(bool, str)`; call **before** doing expensive work.
- `ethics.check_input(text)` / `ethics.check_output(model_text)` → `(bool, str)`; inspect `ethics.get_flagged_for_review()` for recent blocked samples (in-memory, process-local).

**Demo**

```bash
python3 demo.py
```

---

## 5. Limitations

- **Heuristic, not proof:** Blocklists and keywords produce **false positives** (legitimate text containing a blocked substring) and **false negatives** (rephrased harmful content).
- **No persistence:** Rate-limit state and ethics `flags` are lost on restart and are invisible to other processes.
- **No transport or storage security:** Use TLS, auth, and secret management elsewhere in the stack.
- **Sanitisation is narrow:** It does not implement full HTML safety (e.g. arbitrary tags/attributes remain unless they match the specific patterns removed).
- **Single integration helper:** `secure_user_message` validates **input** only; combine with `check_output` for a complete inbound/outbound story.

Tune `max_length`, `max_calls`, `time_window`, `keywords`, and `blocked_patterns` for your domain after measuring false positives in real traffic.
