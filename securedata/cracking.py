"""Dictionary attacks, to show why fast hashes are the wrong tool for passwords."""

from __future__ import annotations

import time
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass
from pathlib import Path

from . import hashing, policy

LEET = str.maketrans({"a": "@", "e": "3", "i": "1", "o": "0", "s": "$", "t": "7"})
SUFFIXES = ["", "1", "12", "123", "1234", "!", "?", "2023", "2024", "2025", "2026", "@", "#"]


def wordlist(path: Path | None = None) -> list[str]:
    if path is None:
        return sorted(policy.common_passwords())
    return [line.strip() for line in path.read_text(errors="ignore").splitlines() if line.strip()]


def mutate(words: Iterable[str]) -> Iterator[str]:
    """A few rules every cracker tries first: capitalisation, leetspeak, digits and symbols at the end."""
    seen: set[str] = set()
    for word in words:
        for base in (word, word.capitalize(), word.upper(), word.translate(LEET), word.capitalize().translate(LEET)):
            for suffix in SUFFIXES:
                candidate = base + suffix
                if candidate not in seen:
                    seen.add(candidate)
                    yield candidate


@dataclass
class CrackResult:
    found: str | None
    algorithm: str | None
    tried: int
    seconds: float

    @property
    def rate(self) -> float:
        return self.tried / self.seconds if self.seconds else 0.0


def _checker(digest: str, algorithm: str) -> Callable[[str], bool]:
    if algorithm in hashing.SLOW:
        return lambda candidate: hashing.verify_password(candidate, digest)
    target = digest.lower()
    fn = hashing.FAST[algorithm]
    return lambda candidate: fn(candidate.encode()) == target


def crack(
    digest: str,
    candidates: Iterable[str],
    algorithm: str | None = None,
    *,
    time_limit: float | None = None,
) -> CrackResult:
    algorithms = [algorithm] if algorithm else hashing.identify(digest)
    if not algorithms:
        raise ValueError("can't tell which algorithm made this hash, pass one explicitly")
    checks = [(name, _checker(digest, name)) for name in algorithms]
    tried, start = 0, time.perf_counter()
    for candidate in candidates:
        tried += 1
        for name, check in checks:
            if check(candidate):
                return CrackResult(candidate, name, tried, time.perf_counter() - start)
        if time_limit and tried % 16 == 0 and time.perf_counter() - start > time_limit:
            break
    return CrackResult(None, None, tried, time.perf_counter() - start)


@dataclass
class BenchRow:
    algorithm: str
    per_second: float

    def time_for(self, guesses: float) -> float:
        return guesses / self.per_second


def benchmark(algorithms: Iterable[str] = hashing.ALGORITHMS, budget: float = 0.4) -> list[BenchRow]:
    rows = []
    for name in algorithms:
        target = hashing.hash_any("benchmark-target", name)
        check = _checker(target, name)
        n, start = 0, time.perf_counter()
        while time.perf_counter() - start < budget:
            check(f"guess{n}")
            n += 1
        rows.append(BenchRow(name, n / (time.perf_counter() - start)))
    return rows
