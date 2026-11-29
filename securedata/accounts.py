"""Registration and login, done properly this time.

The 2023 version wrote `Login&password: alice&Secret1!` in clear text to Authentification.txt.
Now each account stores a salted scrypt hash, the file is created with mode 600 and replaced
atomically, failed logins are rate limited, and unknown emails cost the same time as wrong
passwords so the login can't be used to find out who has an account.
"""

from __future__ import annotations

import json
import os
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path

from . import hashing, policy

MAX_FAILURES = 5
LOCKOUT_SECONDS = 60


def default_home() -> Path:
    return Path(os.environ.get("SECUREDATA_HOME", Path.home() / ".securedata"))


class AccountError(Exception):
    pass


@dataclass
class LoginResult:
    ok: bool
    message: str
    email: str | None = None


class AccountStore:
    def __init__(self, home: Path | None = None, *, clock=time.time):
        self.home = Path(home) if home else default_home()
        self.path = self.home / "accounts.json"
        self.clock = clock
        # Hashed once, used to burn the same amount of time when the email doesn't exist.
        self._dummy = hashing.hash_password("not-a-real-password")

    # -- storage -------------------------------------------------------------

    def _load(self) -> dict:
        if not self.path.exists():
            return {"version": 1, "users": {}}
        return json.loads(self.path.read_text())

    def _save(self, data: dict) -> None:
        self.home.mkdir(parents=True, exist_ok=True, mode=0o700)
        fd, tmp = tempfile.mkstemp(dir=self.home, prefix=".accounts-")
        try:
            with os.fdopen(fd, "w") as fh:
                json.dump(data, fh, indent=2)
            os.chmod(tmp, 0o600)
            os.replace(tmp, self.path)
        except BaseException:
            Path(tmp).unlink(missing_ok=True)
            raise

    # -- API -----------------------------------------------------------------

    def register(self, email: str, password: str) -> str:
        email = policy.normalize_email(email)
        result = policy.check_password(password, email=email)
        if not result.ok:
            raise AccountError("password needs " + ", ".join(result.problems))
        data = self._load()
        if email in data["users"]:
            raise AccountError("an account with this email already exists")
        data["users"][email] = {
            "hash": hashing.hash_password(password),
            "created": int(self.clock()),
            "failures": 0,
            "locked_until": 0,
        }
        self._save(data)
        return email

    def login(self, email: str, password: str) -> LoginResult:
        try:
            email = policy.normalize_email(email)
        except ValueError:
            email = email.strip().lower()
        data = self._load()
        user = data["users"].get(email)
        now = self.clock()

        if user is None:
            hashing.verify_password(password, self._dummy)
            return LoginResult(False, "wrong email or password")
        if user["locked_until"] > now:
            return LoginResult(False, f"too many attempts, try again in {int(user['locked_until'] - now) + 1}s")

        if not hashing.verify_password(password, user["hash"]):
            user["failures"] += 1
            if user["failures"] >= MAX_FAILURES:
                user["locked_until"] = now + LOCKOUT_SECONDS
                user["failures"] = 0
            self._save(data)
            return LoginResult(False, "wrong email or password")

        user["failures"] = 0
        if hashing.needs_rehash(user["hash"]):
            user["hash"] = hashing.hash_password(password)
        user["last_login"] = int(now)
        self._save(data)
        return LoginResult(True, "welcome back", email)

    def emails(self) -> list[str]:
        return sorted(self._load()["users"])
