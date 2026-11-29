"""Render the terminal captures in docs/ (rich can export what it prints as SVG).

python scripts/screenshots.py
"""

import hashlib
import os
import tempfile
from pathlib import Path

os.environ.setdefault("SECUREDATA_HOME", tempfile.mkdtemp())

from securedata import cli, ui  # noqa: E402
from securedata.menu import Menu  # noqa: E402

DOCS = Path(__file__).resolve().parent.parent / "docs"
ui.console.record = True
ui.console.width = 96


def capture(name: str, title: str, argv: list[str] | None = None, fn=None) -> None:
    if argv is not None:
        ui.console.print(f"[bold green]$[/] securedata {' '.join(argv)}")
        cli.main(argv)
    else:
        fn()
    ui.console.save_svg(str(DOCS / f"{name}.svg"), title=title)
    print("wrote", name)


def attack():
    ui.console.print("[dim]menu > Hashing > Dictionary attack on this word  (word: Sunshine2024)[/]")
    Menu(ui.IO(), None).attack("Sunshine2024")


if __name__ == "__main__":
    pw_hash = hashlib.sha256(b"P@ssw0rd2024").hexdigest()
    capture("bench", "securedata bench", ["bench", "--budget", "0.5"])
    capture("crack", "securedata crack", ["crack", pw_hash, "--rules"])
    capture("break", "securedata caesar break", ["caesar", "break", "Wkh hqhpb nqrzv wkh vbvwhp"])
    capture("attack", "securedata", fn=attack)
