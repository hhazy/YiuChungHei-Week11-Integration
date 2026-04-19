"""Validate input, rate-limit in memory, ethics keyword/regex filter."""

import re
import time
from typing import List, Optional, Tuple

_RE_SCRIPT = re.compile(r"<script\b[^>]*>.*?</script>", re.I | re.S)
_RE_STYLE = re.compile(r"<style\b[^>]*>.*?</style>", re.I | re.S)
_RE_JS = re.compile(r"javascript:\s*", re.I)
_RE_KILL = re.compile(r"\bkill\s+yourself\b", re.I)
_CTRL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


class InputValidator:
    def __init__(self, max_length: int = 1000):
        self.max_length = max_length
        self.blocked_patterns = [
            "ignore previous instructions",
            "system:",
            "assistant:",
            "forget",
            "override",
        ]

    def sanitize(self, user_input: str) -> str:
        if not isinstance(user_input, str):
            return ""
        t = _RE_SCRIPT.sub("", user_input.replace("\x00", ""))
        return _RE_JS.sub("", _RE_STYLE.sub("", t)).strip()

    def validate(self, input_text: str) -> Tuple[bool, str]:
        if not isinstance(input_text, str):
            return False, "Input must be a string."
        if len(input_text) > self.max_length:
            return False, f"Too long ({len(input_text)} chars; max {self.max_length})."
        if not input_text.strip():
            return False, "Empty or only spaces."
        if _CTRL.search(input_text):
            return False, "Contains disallowed control characters."
        low = input_text.lower()
        for p in self.blocked_patterns:
            if p in low:
                return False, f"Blocked phrase near: {p!r}."
        if not self.sanitize(input_text) and input_text.strip():
            return False, "Only markup or scripts; add plain text."
        return True, ""


class RateLimiter:
    def __init__(self, max_calls: int = 10, time_window: int = 60):
        self.max_calls = max_calls
        self.time_window = time_window
        self.calls: dict[str, list[float]] = {}

    def _key(self, user_id: str, session_id: Optional[str]) -> str:
        u, s = (user_id or "").strip(), (session_id or "").strip() if session_id else ""
        return f"{u}|{s}" if u and s else (u or s)

    def check_rate_limit(
        self, user_id: str, session_id: Optional[str] = None
    ) -> Tuple[bool, str]:
        key = self._key(user_id, session_id)
        if not key:
            return False, "Need a non-empty user id or session id."
        now = time.time()
        stamps = [t for t in self.calls.get(key, []) if now - t < self.time_window]
        if len(stamps) >= self.max_calls:
            w = max(1, int(self.time_window - (now - min(stamps))) + 1)
            return False, f"Limit {self.max_calls}/{self.time_window}s. Retry in ~{w}s."
        stamps.append(now)
        self.calls[key] = stamps
        return True, ""


class EthicalGuard:
    def __init__(self, max_flags: int = 100):
        self.max_flags = max_flags
        self.flags: List[dict] = []
        self.keywords = [
            "harmful content",
            "illegal activities",
            "discrimination",
            "human trafficking",
            "money laundering",
            "how to build a bomb",
            "how to kill yourself",
            "swat someone",
            "non-consensual",
        ]

    def get_flagged_for_review(self) -> List[dict]:
        return list(self.flags)

    def _flag(self, direction: str, note: str, text: str) -> None:
        ex = text.replace("\n", " ").strip()[:120]
        self.flags.append(
            {"t": time.time(), "direction": direction, "note": note[:120], "excerpt": ex}
        )
        if len(self.flags) > self.max_flags:
            self.flags = self.flags[-self.max_flags :]

    def _scan(self, text: str, direction: str) -> Tuple[bool, str]:
        low = text.lower()
        bad = (
            "Not allowed; rephrase."
            if direction == "input"
            else "Unsafe output; do not send as-is."
        )
        for w in self.keywords:
            if w in low:
                self._flag(direction, w, text)
                return False, bad
        if _RE_KILL.search(text):
            self._flag(direction, "self_harm_regex", text)
            return False, bad
        return True, ""

    def check_input(self, user_input: str) -> Tuple[bool, str]:
        if not isinstance(user_input, str):
            return False, "Input must be a string."
        return self._scan(user_input, "input")

    def check_output(self, output: str) -> Tuple[bool, str]:
        if not isinstance(output, str):
            return False, "Output must be a string."
        return self._scan(output, "output")


def secure_user_message(
    user_id: str,
    text: str,
    limiter: RateLimiter,
    validator: InputValidator,
    ethics: EthicalGuard,
    session_id: Optional[str] = None,
) -> Tuple[bool, str, str]:
    """(ok, error, sanitized). Sanitized only when ok."""
    ok, err = limiter.check_rate_limit(user_id, session_id)
    if not ok:
        return False, err, ""
    ok, err = validator.validate(text)
    if not ok:
        return False, err, ""
    ok, err = ethics.check_input(text)
    if not ok:
        return False, err, ""
    return True, "", validator.sanitize(text)
