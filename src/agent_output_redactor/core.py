"""Streaming reversible redaction across chunk boundaries."""

from __future__ import annotations

import re

PATTERNS = {
    "EMAIL": re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"),
    "PHONE": re.compile(
        r"(?<!\d)(?:\+?1[-. ]?)?(?:\(\d{3}\)[-. ]?|\d{3}[-. ])\d{3}[-. ]\d{4}(?!\d)"
    ),
    "IPV4": re.compile(
        r"(?<!\d)(?:\b(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?!\d)"
    ),
    "API_KEY": re.compile(
        r"\b(?:sk-[A-Za-z0-9_-]{16,}|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,}|xox[baprs]-[A-Za-z0-9-]{10,})\b"
    ),
    "CARD": re.compile(r"(?<!\d)(?:\d[ -]?){13,19}(?!\d)"),
}


def _valid_card(value):
    digits = "".join(c for c in value if c.isdigit())
    if not 13 <= len(digits) <= 19:
        return False
    total = 0
    for index, char in enumerate(reversed(digits)):
        number = int(char)
        if index % 2:
            number *= 2
            if number > 9:
                number -= 9
        total += number
    return total % 10 == 0


class StreamingRedactor:
    """Redacts incrementally, holding back a tail that could be a split secret."""

    def __init__(self, holdback_chars=64):
        if holdback_chars < 0:
            raise ValueError("holdback_chars must not be negative")
        self.holdback_chars = int(holdback_chars)
        self._buffer = ""
        self._vault: dict[str, str] = {}
        self._counters: dict[str, int] = {}

    @property
    def vault(self):
        return dict(self._vault)

    def _redact(self, text):
        def make_repl(kind):
            def repl(match):
                value = match.group(0)
                if kind == "CARD" and not _valid_card(value):
                    return value
                self._counters[kind] = self._counters.get(kind, 0) + 1
                token = f"[{kind}_{self._counters[kind]}]"
                self._vault[token] = value
                return token

            return repl

        out = text
        for kind, pattern in PATTERNS.items():
            out = pattern.sub(make_repl(kind), out)
        return out

    def _safe_cut(self, desired):
        if desired >= len(self._buffer):
            return len(self._buffer)
        boundary = max(
            self._buffer.rfind(separator, 0, desired)
            for separator in (" ", "\n", "\t", ",", ";", ":")
        )
        if boundary >= 0 and desired - boundary <= 256:
            return boundary + 1
        return desired

    def feed(self, chunk):
        self._buffer += str(chunk)
        if len(self._buffer) <= self.holdback_chars:
            return ""
        cut = self._safe_cut(len(self._buffer) - self.holdback_chars)
        ready, self._buffer = self._buffer[:cut], self._buffer[cut:]
        return self._redact(ready)

    def flush(self):
        ready, self._buffer = self._buffer, ""
        return self._redact(ready)

    def restore(self, text):
        out = str(text)
        for token, original in sorted(self._vault.items(), key=lambda item: -len(item[0])):
            out = out.replace(token, original)
        return out


def redact_text(text):
    redactor = StreamingRedactor(holdback_chars=0)
    redacted = redactor.feed(text) + redactor.flush()
    return redacted, redactor.vault
