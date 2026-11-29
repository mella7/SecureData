"""Caesar and affine ciphers, and how to break both without knowing the key.

There are only 25 Caesar keys and 311 affine keys, so breaking them is just trying all of them
and keeping the output that looks most like real language: lowest chi-squared distance from
the expected letter frequencies, with a nudge for recognised common words.
"""

from __future__ import annotations

import math
import string
from dataclasses import dataclass

ALPHABET = 26
VALID_A = [a for a in range(1, ALPHABET) if math.gcd(a, ALPHABET) == 1]

# Letter frequencies in percent (a..z)
FREQUENCIES = {
    "en": [8.17, 1.49, 2.78, 4.25, 12.70, 2.23, 2.02, 6.09, 6.97, 0.15, 0.77, 4.03, 2.41,
           6.75, 7.51, 1.93, 0.10, 5.99, 6.33, 9.06, 2.76, 0.98, 2.36, 0.15, 1.97, 0.07],
    "fr": [7.64, 0.90, 3.26, 3.67, 14.72, 1.07, 0.87, 0.74, 7.53, 0.61, 0.07, 5.46, 2.97,
           7.10, 5.80, 2.52, 1.36, 6.69, 7.95, 7.24, 6.31, 1.84, 0.05, 0.43, 0.13, 0.33],
}  # fmt: skip


def _map_letters(text: str, fn) -> str:
    out = []
    for ch in text:
        if ch in string.ascii_lowercase:
            out.append(chr(fn(ord(ch) - 97) % ALPHABET + 97))
        elif ch in string.ascii_uppercase:
            out.append(chr(fn(ord(ch) - 65) % ALPHABET + 65))
        else:
            out.append(ch)
    return "".join(out)


def caesar_encrypt(text: str, shift: int) -> str:
    return _map_letters(text, lambda x: x + shift)


def caesar_decrypt(text: str, shift: int) -> str:
    return caesar_encrypt(text, -shift)


def _check_a(a: int) -> None:
    if a % ALPHABET not in VALID_A:
        raise ValueError(f"a={a} has no inverse mod 26, pick one of {VALID_A}")


def affine_encrypt(text: str, a: int, b: int) -> str:
    _check_a(a)
    return _map_letters(text, lambda x: a * x + b)


def affine_decrypt(text: str, a: int, b: int) -> str:
    _check_a(a)
    a_inv = pow(a, -1, ALPHABET)
    return _map_letters(text, lambda x: a_inv * (x - b))


COMMON_WORDS = {
    "en": set("the be to of and a in that have i it for not on with he as you do at this but his by from they we "
              "say her she or an will my one all would there their what so up out if about who get which go me is are "
              "was were has had can no yes our your its than then them these those".split()),
    "fr": set("le la les de des du un une et est en que qui dans pour pas sur au aux ce cette il elle nous vous ils "
              "on ne se sa son ses avec par plus mais ou comme tout je tu mon ma mes".split()),
}  # fmt: skip


def score(text: str, lang: str = "en") -> float:
    """Lower is more language-like: letter frequencies, helped by recognising common short words.

    Chi-squared alone gets noisy on short texts; one recognised "the" or "les" usually settles it.
    """
    chi = chi_squared(text, lang)
    words = ["".join(c for c in w if c.isalpha()) for w in text.lower().split()]
    words = [w for w in words if w]
    if not words:
        return chi
    known = sum(len(w) > 1 and w in COMMON_WORDS[lang] for w in words) / len(words)
    return chi / (1 + 4 * known)


def chi_squared(text: str, lang: str = "en") -> float:
    counts = [0] * ALPHABET
    for ch in text.lower():
        if "a" <= ch <= "z":
            counts[ord(ch) - 97] += 1
    total = sum(counts)
    if total == 0:
        return math.inf
    expected = [f / 100 * total for f in FREQUENCIES[lang]]
    return sum((c - e) ** 2 / e for c, e in zip(counts, expected, strict=True))


@dataclass
class Candidate:
    key: tuple[int, ...]
    plaintext: str
    score: float


def break_caesar(ciphertext: str, lang: str = "en", top: int = 3) -> list[Candidate]:
    options = [Candidate((shift,), p := caesar_decrypt(ciphertext, shift), score(p, lang)) for shift in range(ALPHABET)]
    return sorted(options, key=lambda c: c.score)[:top]


def break_affine(ciphertext: str, lang: str = "en", top: int = 3) -> list[Candidate]:
    options = [
        Candidate((a, b), p := affine_decrypt(ciphertext, a, b), score(p, lang))
        for a in VALID_A
        for b in range(ALPHABET)
    ]
    return sorted(options, key=lambda c: c.score)[:top]
