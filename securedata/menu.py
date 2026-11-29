"""The interactive menu. Same flow as the original school assignment:
register, log in, then hashing / RSA / certificate menus, plus the classic ciphers."""

from __future__ import annotations

import hashlib

from . import accounts, asym, classic, cracking, hashing, policy
from .ui import IO, banner, console, fail, human_time, ok, table, warn


class Menu:
    def __init__(self, io: IO, store: accounts.AccountStore):
        self.io = io
        self.store = store
        self.user: str | None = None
        self.key = None
        self.cert = None
        self.last_sealed: str | None = None
        self.last_signed: tuple[bytes, str] | None = None

    # -- helpers -------------------------------------------------------------

    def choose(self, title: str, options: dict[str, str]) -> str:
        console.print()
        console.rule(f"[bold]{title}")
        for k, label in options.items():
            console.print(f"  [cyan]{k}[/]  {label}")
        return self.io.ask("Choice", choices=list(options)).lower()

    @property
    def key_dir(self):
        tag = hashlib.sha256(self.user.encode()).hexdigest()[:12]
        return self.store.home / "keys" / tag

    def need_key(self) -> bool:
        if self.key is None:
            warn("generate a key pair first")
            return False
        return True

    # -- top level -----------------------------------------------------------

    def run(self) -> int:
        console.print(banner())
        try:
            while True:
                if self.user is None:
                    choice = self.choose("Main menu", {"1": "Register", "2": "Log in", "q": "Quit"})
                    if choice == "1":
                        self.register()
                    elif choice == "2":
                        self.login()
                    else:
                        return 0
                else:
                    choice = self.choose(
                        f"Signed in as {self.user}",
                        {
                            "a": "Hashing and dictionary attack",
                            "b": "RSA encryption and signatures",
                            "c": "Certificates",
                            "d": "Classic ciphers (Caesar, affine)",
                            "l": "Log out",
                        },
                    )
                    {"a": self.hashing_menu, "b": self.rsa_menu, "c": self.cert_menu, "d": self.classic_menu}.get(
                        choice, self.logout
                    )()
        except (KeyboardInterrupt, EOFError):
            console.print()
            return 0

    def register(self) -> None:
        while True:
            try:
                email = policy.normalize_email(self.io.ask("Email"))
                break
            except ValueError as exc:
                fail(str(exc))
        while True:
            password = self.io.secret("Password (hidden)")
            result = policy.check_password(password, email=email)
            if not result.ok:
                fail("needs " + ", ".join(result.problems))
                continue
            if self.io.secret("Repeat password") != password:
                fail("passwords don't match")
                continue
            break
        try:
            self.store.register(email, password)
        except accounts.AccountError as exc:
            fail(str(exc))
            return
        ok(f"account created for {email}, stored as a salted scrypt hash")

    def login(self) -> None:
        result = self.store.login(self.io.ask("Email"), self.io.secret("Password (hidden)"))
        if result.ok:
            self.user = result.email
            ok(result.message)
        else:
            fail(f"{result.message}. No account yet? Register first.")

    def logout(self) -> None:
        self.user = self.key = self.cert = None
        self.last_sealed = self.last_signed = None
        ok("logged out")

    # -- A: hashing ----------------------------------------------------------

    def hashing_menu(self) -> None:
        word = self.io.secret("Word to hash (hidden)")
        while True:
            choice = self.choose(
                "Hashing",
                {
                    "a": "SHA-256",
                    "b": "Salted hash (scrypt), twice, to see the salt at work",
                    "c": "Dictionary attack on this word",
                    "d": "Back",
                },
            )
            if choice == "a":
                console.print(hashing.fast_hash(word, "sha256"))
            elif choice == "b":
                for _ in range(2):
                    console.print(hashing.hash_password(word))
                console.print("[dim]Same word, different output: each hash gets its own random salt.[/]")
            elif choice == "c":
                self.attack(word)
            else:
                return

    def attack(self, word: str) -> None:
        candidates = list(cracking.mutate(cracking.wordlist()))
        t = table("Stored as", "Result", "Guesses", "Time")
        for algorithm in ("md5", "sha256", "scrypt"):
            digest = hashing.hash_any(word, algorithm)
            with console.status(f"attacking the {algorithm} hash…"):
                r = cracking.crack(digest, candidates, algorithm, time_limit=8)
            if r.found:
                status = f"[red]cracked: {r.found}[/]"
            else:
                left = len(candidates) - r.tried
                status = f"[green]not cracked in {r.seconds:.0f}s[/]"
                if left and r.rate:
                    status += f" [dim](whole list: ~{human_time(len(candidates) / r.rate)})[/]"
            t.add_row(algorithm, status, f"{r.tried:,}", f"{r.seconds:.2f}s")
        console.print(t)
        console.print(f"[dim]{len(candidates):,} candidates: the built-in list plus common variations.[/]")
        console.print("[dim]A slow hash doesn't make a weak password safe. It makes every single guess expensive.[/]")

    # -- B: RSA --------------------------------------------------------------

    def generate_key(self) -> None:
        passphrase = self.io.secret("Passphrase for the private key (hidden)")
        with console.status("generating a 3072-bit RSA key…"):
            self.key = asym.generate_key()
        priv, pub = asym.save_keypair(self.key, self.key_dir, passphrase)
        ok(f"saved {priv} (encrypted) and {pub}")
        console.print(f"[dim]fingerprint {asym.fingerprint(self.key.public_key())}[/]")

    def rsa_menu(self) -> None:
        while True:
            choice = self.choose(
                "RSA",
                {
                    "a": "Generate a key pair into files",
                    "b": "Encrypt a message",
                    "c": "Decrypt that message",
                    "d": "Sign a message",
                    "e": "Verify that signature",
                    "f": "Back",
                },
            )
            if choice == "a":
                self.generate_key()
            elif choice == "b" and self.need_key():
                self.last_sealed = asym.seal(self.io.ask("Message").encode(), self.key.public_key())
                console.print(self.last_sealed, markup=False)
            elif choice == "c" and self.need_key():
                if self.last_sealed is None:
                    warn("encrypt something first")
                    continue
                ok(asym.open_sealed(self.last_sealed, self.key).decode())
            elif choice == "d" and self.need_key():
                message = self.io.ask("Message to sign").encode()
                self.last_signed = (message, asym.sign(message, self.key))
                console.print(self.last_signed[1])
            elif choice == "e" and self.need_key():
                if self.last_signed is None:
                    warn("sign something first")
                    continue
                message = self.io.ask("Message to check (change it to see verification fail)").encode()
                good = asym.verify(message, self.last_signed[1], self.key.public_key())
                (ok if good else fail)("signature is valid" if good else "signature does NOT match this message")
            elif choice == "f":
                return

    # -- C: certificates -----------------------------------------------------

    def cert_menu(self) -> None:
        while True:
            choice = self.choose(
                "Certificates",
                {
                    "a": "Generate a key pair into files",
                    "b": "Create a self-signed certificate",
                    "c": "Encrypt a message with the certificate",
                    "d": "Back",
                },
            )
            if choice == "a":
                self.generate_key()
            elif choice == "b" and self.need_key():
                cn = self.io.ask("Common name", default=self.user)
                self.cert = asym.self_signed_certificate(self.key, cn)
                path = self.key_dir / "cert.pem"
                path.write_bytes(asym.cert_pem(self.cert))
                info = asym.describe(self.cert)
                ok(f"{info.subject}, valid until {info.not_after:%Y-%m-%d}, saved to {path}")
                console.print(f"[dim]SHA-256 {info.sha256}[/]")
            elif choice == "c":
                if self.cert is None:
                    warn("create a certificate first")
                    continue
                sealed = asym.seal(self.io.ask("Message").encode(), self.cert.public_key())
                console.print(sealed, markup=False)
                if self.key is not None:
                    ok("decrypted again with the matching private key: " + asym.open_sealed(sealed, self.key).decode())
            elif choice == "d":
                return

    # -- D: classic ciphers --------------------------------------------------

    def classic_menu(self) -> None:
        while True:
            choice = self.choose(
                "Classic ciphers",
                {
                    "a": "Caesar: encrypt",
                    "b": "Affine: encrypt",
                    "c": "Break a Caesar or affine ciphertext (no key needed)",
                    "d": "Back",
                },
            )
            if choice == "a":
                text, shift = self.io.ask("Text"), int(self.io.ask("Shift", default="3"))
                console.print(classic.caesar_encrypt(text, shift))
            elif choice == "b":
                text = self.io.ask("Text")
                a = int(self.io.ask(f"a (one of {classic.VALID_A})", default="5"))
                b = int(self.io.ask("b", default="8"))
                try:
                    console.print(classic.affine_encrypt(text, a, b))
                except ValueError as exc:
                    fail(str(exc))
            elif choice == "c":
                text = self.io.ask("Ciphertext")
                lang = self.io.ask("Language", choices=sorted(classic.FREQUENCIES), default="en")
                caesar = classic.break_caesar(text, lang, top=1)[0]
                affine = classic.break_affine(text, lang, top=1)[0]
                best = min((caesar, "Caesar shift"), (affine, "affine a,b"), key=lambda p: p[0].score)
                ok(f"{best[1]} {','.join(map(str, best[0].key))}: [bold]{best[0].plaintext}[/]")
                console.print(f"[dim]tried all {classic.ALPHABET + len(classic.VALID_A) * classic.ALPHABET} keys[/]")
            elif choice == "d":
                return
