"""Terminal output helpers (rich) and the input abstraction the menu uses, so it can be tested."""

from __future__ import annotations

import os
import sys

from rich.console import Console
from rich.panel import Panel
from rich.prompt import Prompt
from rich.table import Table

console = Console(highlight=False)

BANNER = r"""
 ___                        ___       _
/ __| ___ __ _  _ _ _ ___  |   \ __ _| |_ __ _
\__ \/ -_) _| || | '_/ -_) | |) / _` |  _/ _` |
|___/\___\__|\_,_|_| \___| |___/\__,_|\__\__,_|
"""


def banner() -> Panel:
    return Panel.fit(
        f"[bold cyan]{BANNER.strip(chr(10))}[/]\n[dim]a small crypto lab for the terminal[/]", border_style="cyan"
    )


def ok(msg: str) -> None:
    console.print(f"[green]✔[/] {msg}")


def warn(msg: str) -> None:
    console.print(f"[yellow]![/] {msg}")


def fail(msg: str) -> None:
    console.print(f"[red]✘[/] {msg}")


def table(*columns: str, title: str | None = None) -> Table:
    t = Table(title=title, title_justify="left", header_style="bold", border_style="dim")
    for c in columns:
        t.add_column(c)
    return t


def human_time(seconds: float) -> str:
    if seconds < 1:
        return "instantly"
    units = [("years", 31_557_600), ("days", 86_400), ("hours", 3_600), ("minutes", 60), ("seconds", 1)]
    for name, size in units:
        if seconds >= size:
            value = seconds / size
            if name == "years" and value > 1e6:
                return f"{value:.1e} years"
            return f"{value:,.0f} {name}" if value >= 10 else f"{value:.1f} {name}"
    return f"{seconds:.1f} seconds"


class IO:
    """Real terminal input. Tests swap in a scripted version."""

    def ask(self, prompt: str, choices: list[str] | None = None, default: str | None = None) -> str:
        return Prompt.ask(prompt, choices=choices, default=default, console=console, case_sensitive=False)

    def secret(self, prompt: str) -> str:
        env = os.environ.get("SECUREDATA_PASSPHRASE")
        if env is not None and "passphrase" in prompt.lower():
            return env
        if not sys.stdin.isatty():
            return sys.stdin.readline().rstrip("\n")
        return Prompt.ask(prompt, password=True, console=console)
