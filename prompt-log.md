# HW6
_Exported on 19/04/2026 at 21:43:47 GMT+8 from Cursor (3.1.15)_

---

**User**

read @T11_security_template.py, finish @security.py 
construct InputValidator class:
- check input length limits
- validate input format
- sanitise potentially harmful content
- return helpful error messages

---

**Cursor**

Reading the template and current `security.py` to implement `InputValidator`.



Checking the README for assignment constraints.



Fixing a syntax error: `return True, "Valid"` is mis-indented outside `validate`. Implementing `InputValidator` with length checks, format validation, sanitization, and helpful errors. Adding minimal `RateLimiter` and `EthicalGuard` so the file matches its header and stays within the 100–150 line target.



Adding a check that rejects input that becomes empty after sanitization (e.g. only markup), linking validation to sanitization.



Here is what was wrong and what was implemented.

### Fix
The old `security.py` had a **syntax error**: `return True, "Valid"` sat at **class level** (outside `validate`), so the file would not run.

### `InputValidator` (aligned with `T11_security_template.py`)
- **Length:** Rejects non-strings; rejects empty/whitespace-only input; rejects when `len(input_text) > max_length` with the **actual length** and the **limit** in the message.
- **Format:** Requires a `str`; rejects **control characters** (except tab/newline) with a short explanation.
- **Sanitisation:** `sanitize()` strips **NUL bytes**, **`<script>`…`</script>`**, **`<style>`…`</style>`**, and **`javascript:`** prefixes, then **strips** whitespace. `validate()` runs **`sanitize`** before success and rejects if nothing usable is left (e.g. only markup).
- **Prompt-style phrases:** Same **blocked substrings** as the template (case-insensitive), with a message that names the **matched pattern**.
- **Success:** `(True, "")` so the second value is only an error string when invalid.

### Usage
Call **`validate`** first; if it returns `(True, "")`, use **`sanitize(input_text)`** as the text you pass on to the rest of the app.

`RateLimiter` and `EthicalGuard` are small, working versions so the file still matches your header and **~100–150 lines** target (file is about **147** lines). No logging library was added (per `.cursorrules`).

---

**User**

in @security.py , change if it doesnt satisfy below requirements:

In RateLimiter class:
- track request counts per user/session
- enforce limits like 10 requests per minute
- return appropriate error when limit exceeded
- resets after time window

---

**Cursor**

Enhancing `RateLimiter`: the logic is mostly correct; we'll clarify per-user/session tracking, document the 10/minute default, add a retry-after hint (sliding window reset), and optionally support an explicit session key.



Updating `RateLimiter` to document per-user/session tracking, support an optional `session_id`, improve the limit-exceeded message (including retry timing), and clarify sliding-window reset behavior.



Here is what changed in `RateLimiter`:

### Per user / per session
- **`_limit_key`** builds a separate bucket for:
  - user only: `user:{user_id}`
  - session only: `session:{session_id}` (if you pass `user_id=""` and a session string)
  - both: `user:{user_id}|session:{session_id}` when you pass **`session_id`**
- **`check_rate_limit(user_id, session_id=None)`** — same single-argument usage as before; optional second argument for session-scoped limits.

### 10 requests per minute
- Still **`max_calls=10`**, **`time_window=60`** in `__init__`, documented in the class docstring as 10 requests per 60 seconds.

### When over the limit
- Returns **`(False, "...")`** with **`max_calls`**, **`time_window`**, and an approximate **`retry_after`** (seconds until the oldest counted request leaves the window).

### Reset after the time window
- Same **sliding window** as before: timestamps older than **`time_window`** are dropped each call, so counts **drop automatically** as requests age out; the docstring states that explicitly.

```93:144:/Users/yiu/Desktop/University/Yr4/Sem2/IIMT3688/sentinel/security.py
class RateLimiter:
    """
    Tracks request counts per user and/or session and enforces a cap over time.

    Default: 10 requests per 60 seconds (10 per minute). Uses a sliding window:
    each request timestamp is kept until it is older than ``time_window`` seconds,
    then it no longer counts—so the effective limit resets as old calls expire.
    """
    ...
    def check_rate_limit(
        self, user_id: str, session_id: Optional[str] = None
    ) -> Tuple[bool, str]:
        ...
```

---

**User**

In @security.py , change if EthicalGuard class doesnt do the following to accomplish content filtering:
- check for harmful content patterns
- filter inappropriate requests
- logs fagged content for review
- provides appropriate user feedback

---

**Cursor**

Reading `EthicalGuard` and updating it to add pattern checks, clearer filtering feedback, and a review trail without using the logging library (per `.cursorrules`).



Enhancing `EthicalGuard` with structured harmful-pattern checks, recording flagged items for human review (in-memory + optional JSONL file — no `logging` module per `.cursorrules`), and clearer user-facing messages.



Here is what was updated in `EthicalGuard`:

### Harmful content patterns
- Keeps the original **`blocked_topics`** string checks.
- Adds **`_harmful_phrases`** by category (e.g. `illegal_activity`, `violence`, `self_harm`, `harassment`, `exploitation`).
- Adds **`_compiled_patterns`** for a couple of regex-based cases (e.g. `kill yourself`, swatting-style wording).

### Filtering inappropriate requests / output
- **`check_input`** / **`check_output`** run a shared **`_scan_text`** so the same rules apply to user text and model text.
- Blocked items return **`(False, …)`** with a category-specific explanation (and output failures get an extra line that the response should not be shipped as-is).

### “Logging” flagged content for review (no `logging` library)
- Every block calls **`_log_flagged`**, which appends a structured record to an in-memory **`deque`** (bounded by **`max_flagged_entries`**, default 200).
- If you pass **`review_log_file="ethical_review.jsonl"`** (or any path), the same record is **appended as one JSON line per flag** using plain **`open` / `json`** — not the `logging` package, in line with `.cursorrules`.
- **`get_flagged_for_review()`** returns a **list** of those records for humans to inspect.

### User feedback
- Central **`_feedback`** map drives short, actionable messages (including a crisis pointer for **`self_harm`**).
- Non-string input/output gets a clear validation-style message.

Optional persistent review trail:

```python
guard = EthicalGuard(review_log_file="ethical_review.jsonl")
```

---

**User**

In @security.py 
DELETE or DO NOT ADD:
- monitoring or metrics code
- logging module or log files
- health checks
- async, threading, or external services
- enterprise security features (JWT, OAuth, Redis)
- unused imports
- over-engineered error handling

Keep ONLY:
- InputValidator (length, format, sanitization)
- RateLimiter (in-memory, simple time window)
- EthicalGuard (keyword / regex filtering, simple flag record)
- Minimal integration wrapper

Keep total length ~100–150 lines.
Prioritize clarity 

---

**Cursor**

Reading `security.py` and rewriting it into a minimal ~100–150 line version per your constraints.



Rewriting `security.py` into a compact module: removing file logging, JSON, deque, datetime, and verbose structures; adding a small integration helper.



Trimming the file to meet the ~100–150 line target.



Splitting long `check_input` / `check_output` lines for readability.



Here is what changed.

### Removed
- **`logging`**, **log files**, **`json`**, **`deque`**, **`datetime`**
- Large feedback maps, file-based review, and heavy branching
- Old header comments about line counts

### Kept (simplified)
- **`InputValidator`**: length, empty/control checks, blocked instruction substrings, `sanitize()` (script/style/JS URL + NUL), markup-only rejection. Regexes are **module-level** so they are compiled once.
- **`RateLimiter`**: in-memory sliding window, default **10 / 60s**, combined **user|session** key, short error text.
- **`EthicalGuard`**: one **`keywords`** list plus **`_RE_KILL`**; **`flags`** list capped at **`max_flags`** with **`get_flagged_for_review()`**; each flag is **`{t, direction, note, excerpt}`** using **`time.time()`** only.
- **`secure_user_message(...)`**: runs limit → validate → ethics → returns **`(ok, err, sanitized)`**.

### Size
About **147 lines**, no unused imports, no async/threading/services/enterprise pieces.

Example:

```python
ok, err, clean = secure_user_message("user-1", raw, limiter, validator, ethics)
# or ethics.get_flagged_for_review() after a block
```

---

**User**

Next, create test_security.py for HW 6 using my existing security.py.

STRICT CONSTRAINTS:
- This file ONLY tests existing behavior in security.py
- DO NOT re-implement validation, rate limiting, or ethics logic
- DO NOT add logging, monitoring, or metrics
- DO NOT use pytest or unittest
- Use plain Python with assert statements only
- Keep the file short 


Import ONLY the following from security.py:
- InputValidator
- RateLimiter
- EthicalGuard
- secure_user_message

Do not import anything else.


---

**Cursor**

Reading `security.py` to assert its exact behavior.



Creating a short `test_security.py` that asserts observable outcomes by calling your module only.



Here is what was added.

### `test_security.py`
- **Imports only** `InputValidator`, `RateLimiter`, `EthicalGuard`, and `secure_user_message` from `security`.
- **`main()`** runs plain **`assert`** checks against real return values (strings, booleans, sanitized text, flag list length).
- **`if __name__ == "__main__"`** runs `main()` and prints a one-line success message.

### What is covered
- **InputValidator**: OK input, too long, whitespace-only, non-string, blocked phrase, markup-only, and **`sanitize`** stripping script / leaving normal HTML alone.
- **RateLimiter**: two allowed calls then a block, session-only key, empty key error.
- **EthicalGuard**: OK input, non-string input, keyword block + **`get_flagged_for_review()`** length, OK output.
- **secure_user_message**: validation failure (spaces-only), ethics failure, then a full success path with sanitized output.

Run from the project folder:

`python3 test_security.py`

---

**User**

In @test_security.py ,
Correct failing expectations:
   - For empty string validation, expect "Empty or only spaces."
   - Do NOT expect "Only markup" for empty input

Relax error message assertions:
   - Use substring checks (e.g. "in err") instead of exact equality

Remove unnecessary sanitize output assertions
   - Do not test exact sanitized value

Split tests into small functions:
   - test_input_validator()
   - test_rate_limiter()
   - test_ethical_guard()
   - test_integration()

Keep asserts only, no pytest/unittest, no logging

---

**Cursor**

Refactoring tests into four functions, fixing empty-string expectations, relaxing message checks, and removing exact sanitize assertions.



Fixing integration call argument order (limiter vs validator) and simplifying the rate-limit assertion.



Here is what was updated.

### Empty input
- **`validate("")`** and **`validate("   ")`** now expect **`"Empty or only spaces."` in `err`** and explicitly assert **`"Only markup" not in err`** (same for **`secure_user_message`** with `""` and `"   "`).

### Relaxed messages
- Replaced exact **`err == ...`** with **`"substring" in err`** (or **`in msg`**) where it still pins behavior (e.g. **`"string"`** for non-string, **`"Too long"`**, **`"Blocked phrase"`**, **`"Limit"`** / **`"Retry"`**, **`"Not allowed"`**).

### Sanitize
- Removed all assertions on **exact** `sanitize()` return values.

### Structure
- **`test_input_validator()`**, **`test_rate_limiter()`**, **`test_ethical_guard()`**, **`test_integration()`**, all called from **`main()`**.

### Integration fix
- **`secure_user_message`** is now called with the right order: **`(user_id, text, lim, v, eth)`** (limiter then validator), not validator first.

### Success path
- Last integration check uses **`assert ok and not err and out`** so we only require a non-empty sanitized result, not **`out == "hello world"`**.

---

**User**

in @test_security.py ,


1. Reformat the entire file to proper Python style:
   - one statement per line
   - correct indentation
   - readable function definitions
2. Deduplicate empty-input tests:
   - keep one test for "" and one for " "
   - remove redundant repetitions
3.Remove unnecessary negative checks like
   `"Only markup" not in err` where not needed.
4. Keep behavior coverage the same:
   - InputValidator
   - RateLimiter
   - EthicalGuard
   - secure_user_message integration
5. Give valid error messages to each error
6. Do NOT add pytest, logging, monitoring, or new logic.
7. Keep the file concise and readable.

Do not change security.py.


---

**Cursor**

Deduplicating empty cases: keeping `""` and `" "` once each across the file; running the integration empty check through the pipeline with `" "` only (removing the duplicate `""` integration call).



Using `""` only in `test_input_validator` and `" "` only in `test_integration` so each appears once.



Here is what changed.

### Style
- Blank lines between logical groups.
- Each **`assert`** is its own line with a short **message** (second argument).
- **`(ok, err)`** unpacked before asserts; compound checks split (e.g. rate-limit uses separate asserts for **`"Limit"`** and **`"Retry"`**).

### Empty input (deduped)
- **`""`**: only **`test_input_validator()`** via **`v.validate("")`**.
- **`" "`**: only **`test_integration()`** via **`secure_user_message(..., " ", ...)`** so the pipeline is still exercised once for space-only input.

### Removed
- All **`"Only markup" not in err`** checks.
- Duplicate **`"   "`** / second empty **`secure_user_message`** case.

### Coverage (unchanged)
- **InputValidator**: ok path, too long, **`""`**, non-string, blocked phrase, markup-only.
- **RateLimiter**: two allowed, third blocked, session-only key, blank key rejected.
- **EthicalGuard**: ok input, non-string, keyword block + flag count, ok output.
- **Integration**: space-only failure, ethics failure, success with non-empty **`out`**.

### Constraints
- Still **assert-only**, no pytest/unittest/logging; **`security.py`** untouched.

---

**User**

Now create demo.py, to demonstrate security features as in @security.py .


- Use my existing security.py exactly as written
- Import InputValidator, RateLimiter, EthicalGuard, secure_user_message
- Just print results to the console

This file should:
1. Initialize the security components
2. Show one valid request that passes
3. Show one blocked request (e.g. empty input)
4. Show one blocked request due to ethical guard
5. Print clear output for each case


---

**Cursor**

### Added `demo.py`

- Imports **`InputValidator`**, **`RateLimiter`**, **`EthicalGuard`**, and **`secure_user_message`** from your **`security.py`** (unchanged).
- **`main()`** builds one validator, limiter, ethics guard, and a fixed **`demo-user`**, then prints three labeled scenarios:

1. **Valid** — normal string; shows **`ok: True`**, empty error, and sanitized text.  
2. **Blocked (empty)** — single space **`" "`**; fails validation with **`Empty or only spaces.`**  
3. **Blocked (ethics)** — sentence containing **`illegal activities`**; fails ethics with **`Not allowed; rephrase.`**

Run it from the project folder:

`python3 demo.py`

---

**User**

run @security.py 

---

**Cursor**

`python3 security.py` finished successfully (**exit code 0**).

`security.py` only defines helpers (classes + `secure_user_message`); it has **no** `if __name__ == "__main__"` block, so there is **no console output** when you run it by itself—it just loads the module.

To **see** behavior on the terminal, use:

- `python3 demo.py` — walkthrough of valid / blocked cases  
- `python3 test_security.py` — assert-based checks  

If you want `python3 security.py` to print something (e.g. a one-line “loaded” or a tiny self-check), say what you’d like it to do and we can add it.

---

**User**

run @demo.py 

now create README.md as Security documentation (1-2 pages). It should document:
• Short system overview (problem, workflow, key components)
• Threat model
• Security measures implemented
• How to use the security module
• Limitations

Keep it precise and accurate, dont make it too long

---

**Cursor**

Reviewing `security.py` and `demo.py` to ensure the README matches the implementation.



Created **`README.md`** at the project root with security-focused documentation. It includes:

1. **System overview** — Why the layer exists, the **rate limit → validate → ethics → sanitise** flow, and a short table for the four pieces.
2. **Threat model** — What the code is meant to mitigate vs. what it **does not** cover (identity, multi-host memory, advanced jailbreaks, output not wired into `secure_user_message`, etc.).
3. **Security measures** — Descriptions aligned with **`security.py`** (no extra features).
4. **How to use** — Imports, construction, **`secure_user_message`**, optional direct use of each class, and **`python3 demo.py`**.
5. **Limitations** — False positives/negatives, in-memory state, no TLS/secrets, narrow sanitisation, and the input-only integration helper.

Length is roughly **1–2 pages** in a normal viewer; wording is kept factual and tied to the current implementation.

