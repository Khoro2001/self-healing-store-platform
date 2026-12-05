"""Application-level attack detection: the second line of defence behind the WAF.

Requests that look like an attack are blocked with 403 and counted by attack type, so
Prometheus can alert on them. Login attempts are rate-limited per client to stop
password guessing. The WAF in front of the service blocks most of this first; this layer
catches anything that reaches the app (defence in depth).
"""
from __future__ import annotations

import re
import time
from collections import defaultdict, deque
from urllib.parse import unquote_plus

SIGNATURES: dict[str, re.Pattern] = {
    "sql_injection": re.compile(r"(\bunion\b.+\bselect\b|\bor\b\s+['\"]?\d+['\"]?\s*=\s*['\"]?\d+|;\s*drop\s+table|'\s*--|\bsleep\s*\(|"
                                r"information_schema)", re.I),
    "xss": re.compile(r"(<\s*script|javascript:|on(error|load)\s*=|<\s*img[^>]+src\s*=)", re.I),
    "path_traversal": re.compile(r"(\.\./|\.\.\\|%2e%2e|/etc/passwd|/proc/self)", re.I),
    "command_injection": re.compile(r"(;\s*(cat|ls|id|whoami|curl|wget)\b|\$\(|`[^`]+`|\|\s*(sh|bash)\b)", re.I),
}
LOG4SHELL = re.compile(r"\$\{\s*(jndi|lower|upper|env|sys)\s*:", re.I)   # JNDI lookup probes, incl. obfuscated forms
SCANNER_AGENTS = re.compile(r"(sqlmap|nikto|nmap|masscan|zgrab|dirbuster|gobuster|wpscan|acunetix)", re.I)


def classify(path: str, query: str, body: str, user_agent: str, headers: str = "") -> str | None:
    """Return the attack type, or None if the request looks normal."""
    if SCANNER_AGENTS.search(user_agent or ""):
        return "scanner"
    if LOG4SHELL.search(unquote_plus(f"{path}?{query}\n{body[:20000]}\n{headers}")):
        return "log4shell"
    text = unquote_plus(f"{path}?{query}\n{body[:20000]}")
    for name, pattern in SIGNATURES.items():
        if pattern.search(text):
            return name
    return None


class LoginRateLimiter:
    """Sliding window: at most `limit` login attempts per client per `window` seconds."""

    def __init__(self, limit: int = 5, window: float = 60.0):
        self.limit, self.window = limit, window
        self.hits: dict[str, deque] = defaultdict(deque)

    def allow(self, client: str, now: float | None = None) -> bool:
        now = time.monotonic() if now is None else now
        q = self.hits[client]
        while q and now - q[0] > self.window:
            q.popleft()
        if len(q) >= self.limit:
            return False
        q.append(now)
        return True
