"""Password and email rules for registration."""

from __future__ import annotations

import math
import string
from dataclasses import dataclass
from functools import cache
from importlib.resources import files

from email_validator import EmailNotValidError, validate_email

MIN_LENGTH = 8
SPECIALS = set(string.punctuation)


@dataclass
class PolicyResult:
    ok: bool
    problems: list[str]
    entropy_bits: float


@cache
def common_passwords() -> frozenset[str]:
    text = files("securedata.data").joinpath("common-passwords.txt").read_text()
    return frozenset(line.strip().lower() for line in text.splitlines() if line.strip())


def estimate_entropy(password: str) -> float:
    """Charset size times length. Optimistic on purpose: it's an upper bound, not a promise."""
    pool = 0
    if any(c.islower() for c in password):
        pool += 26
    if any(c.isupper() for c in password):
        pool += 26
    if any(c.isdigit() for c in password):
        pool += 10
    if any(c in SPECIALS for c in password):
        pool += len(SPECIALS)
    if any(not c.isascii() for c in password):
        pool += 100
    return round(len(password) * math.log2(pool), 1) if pool else 0.0


def check_password(password: str, *, email: str | None = None) -> PolicyResult:
    problems = []
    if len(password) < MIN_LENGTH:
        problems.append(f"at least {MIN_LENGTH} characters")
    if not any(c.isupper() for c in password):
        problems.append("one uppercase letter")
    if not any(c.islower() for c in password):
        problems.append("one lowercase letter")
    if not any(c.isdigit() for c in password):
        problems.append("one digit")
    if not any(c in SPECIALS for c in password):
        problems.append("one special character")

    # Ticking every box isn't enough if the password is on every cracking list.
    lowered = password.lower()
    stripped = lowered.rstrip(string.digits + string.punctuation)
    if lowered in common_passwords() or stripped in common_passwords():
        problems.append("not a well-known password (it's in the built-in wordlist)")
    if email and len(email.split("@")[0]) >= 3 and email.split("@")[0].lower() in lowered:
        problems.append("not contain your email name")
    return PolicyResult(ok=not problems, problems=problems, entropy_bits=estimate_entropy(password))


def normalize_email(email: str) -> str:
    """Validate the syntax (no DNS lookups) and return the normalized form, or raise ValueError."""
    try:
        return validate_email(email.strip(), check_deliverability=False).normalized.lower()
    except EmailNotValidError as exc:
        raise ValueError(str(exc)) from exc
