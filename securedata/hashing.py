"""Fast hashes (fine for integrity, bad for passwords) and slow salted ones (what passwords need).

Password hashes are stored as self-describing strings so the parameters can change later
without breaking old accounts:

    scrypt$n=32768,r=8,p=1$<salt b64>$<hash b64>
    pbkdf2-sha256$i=600000$<salt b64>$<hash b64>
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import os

FAST = {
    "md5": lambda b: hashlib.md5(b, usedforsecurity=False).hexdigest(),
    "sha1": lambda b: hashlib.sha1(b, usedforsecurity=False).hexdigest(),
    "sha256": lambda b: hashlib.sha256(b).hexdigest(),
    "sha512": lambda b: hashlib.sha512(b).hexdigest(),
    "sha3-256": lambda b: hashlib.sha3_256(b).hexdigest(),
    "blake2b": lambda b: hashlib.blake2b(b).hexdigest(),
}
SLOW = ("scrypt", "pbkdf2-sha256")
ALGORITHMS = (*FAST, *SLOW)

SCRYPT_N, SCRYPT_R, SCRYPT_P = 2**15, 8, 1
PBKDF2_ITERATIONS = 600_000  # OWASP 2023 recommendation for PBKDF2-HMAC-SHA256
_MAXMEM = 64 * 1024 * 1024


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode().rstrip("=")


def _unb64(text: str) -> bytes:
    return base64.b64decode(text + "=" * (-len(text) % 4))


def fast_hash(text: str, algorithm: str) -> str:
    return FAST[algorithm](text.encode())


def hash_password(
    password: str, algorithm: str = "scrypt", *, n: int | None = None, iterations: int | None = None
) -> str:
    n = n or SCRYPT_N
    iterations = iterations or PBKDF2_ITERATIONS
    salt = os.urandom(16)
    if algorithm == "scrypt":
        dk = hashlib.scrypt(password.encode(), salt=salt, n=n, r=SCRYPT_R, p=SCRYPT_P, maxmem=_MAXMEM, dklen=32)
        return f"scrypt$n={n},r={SCRYPT_R},p={SCRYPT_P}${_b64(salt)}${_b64(dk)}"
    if algorithm == "pbkdf2-sha256":
        dk = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, iterations)
        return f"pbkdf2-sha256$i={iterations}${_b64(salt)}${_b64(dk)}"
    raise ValueError(f"not a password hashing algorithm: {algorithm}")


def _params(text: str) -> dict[str, int]:
    return {k: int(v) for k, v in (item.split("=") for item in text.split(","))}


def verify_password(password: str, encoded: str) -> bool:
    try:
        scheme, params, salt_b64, hash_b64 = encoded.split("$")
        salt, expected = _unb64(salt_b64), _unb64(hash_b64)
        p = _params(params)
        if scheme == "scrypt":
            dk = hashlib.scrypt(
                password.encode(), salt=salt, n=p["n"], r=p["r"], p=p["p"], maxmem=_MAXMEM, dklen=len(expected)
            )
        elif scheme == "pbkdf2-sha256":
            dk = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, p["i"], dklen=len(expected))
        else:
            return False
    except (ValueError, KeyError):
        return False
    return hmac.compare_digest(dk, expected)


def needs_rehash(encoded: str) -> bool:
    return not encoded.startswith(f"scrypt$n={SCRYPT_N},r={SCRYPT_R},p={SCRYPT_P}$")


def identify(digest: str) -> list[str]:
    """Best guess at which algorithm produced a hash, from its shape."""
    digest = digest.strip()
    if digest.startswith("scrypt$"):
        return ["scrypt"]
    if digest.startswith("pbkdf2-sha256$"):
        return ["pbkdf2-sha256"]
    if not all(c in "0123456789abcdefABCDEF" for c in digest):
        return []
    return {32: ["md5"], 40: ["sha1"], 64: ["sha256", "sha3-256"], 128: ["sha512", "blake2b"]}.get(len(digest), [])


def hash_any(text: str, algorithm: str) -> str:
    return hash_password(text, algorithm) if algorithm in SLOW else fast_hash(text, algorithm)
