"""Command line entry point. With no arguments it starts the interactive menu."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__, accounts, asym, classic, cracking, hashing, policy
from .ui import IO, console, fail, human_time, ok, table, warn


def _read_input(text: str | None, path: Path | None) -> bytes:
    if path is not None:
        return sys.stdin.buffer.read() if str(path) == "-" else path.read_bytes()
    if text is not None:
        return text.encode()
    if not sys.stdin.isatty():
        return sys.stdin.buffer.read()
    return IO().ask("Message").encode()


def _passphrase(io: IO, confirm: bool = False) -> str:
    first = io.secret("Key passphrase")
    if confirm and io.secret("Repeat passphrase") != first:
        raise asym.CryptoError("passphrases don't match")
    return first


# --------------------------------------------------------------------------- accounts


def cmd_register(args, io: IO) -> int:
    store = accounts.AccountStore(args.home)
    email = io.ask("Email")
    password = io.secret("Password")
    if io.secret("Repeat password") != password:
        fail("passwords don't match")
        return 1
    try:
        email = store.register(email, password)
    except (accounts.AccountError, ValueError) as exc:
        fail(str(exc))
        return 1
    ok(f"account created for {email}")
    return 0


def cmd_login(args, io: IO) -> int:
    result = accounts.AccountStore(args.home).login(io.ask("Email"), io.secret("Password"))
    (ok if result.ok else fail)(result.message)
    return 0 if result.ok else 1


def cmd_check(args, io: IO) -> int:
    password = io.secret("Password to check")
    result = policy.check_password(password)
    if result.ok:
        ok(f"meets the policy, about {result.entropy_bits:.0f} bits by character-set estimate")
    else:
        fail("needs " + ", ".join(result.problems))
    return 0 if result.ok else 1


# --------------------------------------------------------------------------- hashing


def cmd_hash(args, io: IO) -> int:
    text = args.text if args.text is not None else io.secret("Text to hash")
    algorithms = hashing.ALGORITHMS if args.all else [args.algorithm]
    t = table("Algorithm", "Digest")
    t.columns[1].overflow = "fold"
    for name in algorithms:
        t.add_row(name, hashing.hash_any(text, name))
    console.print(t)
    return 0


def cmd_crack(args, io: IO) -> int:
    words = cracking.wordlist(args.wordlist)
    candidates = cracking.mutate(words) if args.rules else words
    try:
        with console.status("trying candidates…"):
            result = cracking.crack(args.digest, candidates, args.algorithm, time_limit=args.time_limit)
    except ValueError as exc:
        fail(str(exc))
        return 2
    rate = f"{result.tried:,} guesses in {result.seconds:.2f}s ({result.rate:,.0f}/s)"
    if result.found is None:
        warn(f"not found. {rate}")
        return 1
    ok(f"[bold]{result.found}[/] ({result.algorithm}) after {rate}")
    return 0


def cmd_bench(args, io: IO) -> int:
    with console.status("measuring…"):
        rows = cracking.benchmark(budget=args.budget)
    t = table(
        "Algorithm",
        "Guesses / second",
        "10M-word list",
        "8 chars, all printable",
        title="Guessing speed on one CPU core, in Python",
    )
    for row in rows:
        t.add_row(
            row.algorithm, f"{row.per_second:,.0f}", human_time(row.time_for(10e6)), human_time(row.time_for(95**8))
        )
    console.print(t)
    console.print(
        "[dim]A GPU is 1,000 to 100,000 times faster on the fast hashes,"
        " and helps far less against scrypt, which is built to be memory-hard.[/]"
    )
    return 0


# --------------------------------------------------------------------------- classic ciphers


def _show_candidates(cands: list[classic.Candidate], label) -> None:
    t = table("Key", "Score", "Plaintext")
    for i, c in enumerate(cands):
        style = "bold green" if i == 0 else "dim"
        t.add_row(label(c.key), f"{c.score:.1f}", c.plaintext, style=style)
    console.print(t)


def cmd_caesar(args, io: IO) -> int:
    if args.action == "break":
        _show_candidates(classic.break_caesar(args.text, args.lang, top=args.top), lambda k: f"shift {k[0]}")
        return 0
    if args.key is None:
        fail("--key is required")
        return 2
    fn = classic.caesar_encrypt if args.action == "encrypt" else classic.caesar_decrypt
    console.print(fn(args.text, args.key))
    return 0


def cmd_affine(args, io: IO) -> int:
    if args.action == "break":
        _show_candidates(classic.break_affine(args.text, args.lang, top=args.top), lambda k: f"a={k[0]} b={k[1]}")
        return 0
    if args.a is None or args.b is None:
        fail("-a and -b are required")
        return 2
    fn = classic.affine_encrypt if args.action == "encrypt" else classic.affine_decrypt
    try:
        console.print(fn(args.text, args.a, args.b))
    except ValueError as exc:
        fail(str(exc))
        return 2
    return 0


# --------------------------------------------------------------------------- RSA and certificates


def _write_or_print(data: str, out: Path | None) -> None:
    if out:
        out.write_text(data)
        ok(f"written to {out}")
    else:
        console.print(data, end="", markup=False, highlight=False, soft_wrap=True)


def cmd_rsa(args, io: IO) -> int:
    if args.action == "keygen":
        with console.status(f"generating a {args.bits}-bit key…"):
            key = asym.generate_key(args.bits)
        priv, pub = asym.save_keypair(key, args.out, _passphrase(io, confirm=True), args.name)
        ok(f"private key {priv} (encrypted, mode 600)")
        ok(f"public key  {pub}  {asym.fingerprint(key.public_key())}")
        return 0
    if args.action == "encrypt":
        _write_or_print(asym.seal(_read_input(args.text, args.input), asym.load_public_key(args.to)), args.output)
        return 0
    if args.action == "decrypt":
        key = asym.load_private_key(args.key, _passphrase(io))
        armored = _read_input(args.text, args.input).decode()
        sys.stdout.buffer.write(asym.open_sealed(armored, key))
        return 0
    if args.action == "sign":
        key = asym.load_private_key(args.key, _passphrase(io))
        _write_or_print(asym.sign(_read_input(args.text, args.input), key) + "\n", args.output)
        return 0
    if args.action == "verify":
        good = asym.verify(
            _read_input(args.text, args.input), args.signature.read_text(), asym.load_public_key(args.pub)
        )
        (ok if good else fail)("signature is valid" if good else "signature is NOT valid")
        return 0 if good else 1
    return 2


def cmd_cert(args, io: IO) -> int:
    if args.action == "create":
        key = asym.load_private_key(args.key, _passphrase(io))
        cert = asym.self_signed_certificate(key, args.cn, days=args.days, organization=args.org)
        args.output.write_bytes(asym.cert_pem(cert))
        ok(f"self-signed certificate for {args.cn} written to {args.output}")
        args.path = args.output
    if args.action in ("create", "show"):
        info = asym.describe(asym.load_cert(args.path))
        t = table("Field", "Value")
        t.columns[1].overflow = "fold"
        for label, value in [
            ("Subject", info.subject),
            ("Issuer", info.issuer + ("  [green](self-signed, signature checks out)[/]" if info.self_signed else "")),
            ("Serial", info.serial),
            ("Valid", f"{info.not_before:%Y-%m-%d} to {info.not_after:%Y-%m-%d}"
             + ("" if info.valid_now else "  [red](not valid right now)[/]")),
            ("Key", info.key),
            ("SHA-256", info.sha256),
        ]:  # fmt: skip
            t.add_row(label, value)
        console.print(t)
        return 0
    if args.action == "encrypt":
        _write_or_print(asym.seal(_read_input(args.text, args.input), asym.load_public_key(args.path)), args.output)
        return 0
    return 2


# --------------------------------------------------------------------------- parser


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="securedata", description="A small crypto lab for the terminal.")
    p.add_argument("--version", action="version", version=f"securedata {__version__}")
    p.add_argument("--home", type=Path, help="where accounts and keys live (default ~/.securedata)")
    sub = p.add_subparsers(dest="command")

    sub.add_parser("menu", help="interactive menu (the default)")
    sub.add_parser("register", help="create an account").set_defaults(fn=cmd_register)
    sub.add_parser("login", help="check a login").set_defaults(fn=cmd_login)
    sub.add_parser("check-password", help="test a password against the policy").set_defaults(fn=cmd_check)

    h = sub.add_parser("hash", help="hash text with one or all algorithms")
    h.add_argument("text", nargs="?", help="omit to type it hidden")
    h.add_argument("-a", "--algorithm", choices=hashing.ALGORITHMS, default="sha256")
    h.add_argument("--all", action="store_true")
    h.set_defaults(fn=cmd_hash)

    c = sub.add_parser("crack", help="dictionary attack on a hash")
    c.add_argument("digest")
    c.add_argument("-a", "--algorithm", choices=hashing.ALGORITHMS, help="default: guess from the hash")
    c.add_argument("-w", "--wordlist", type=Path, help="default: the built-in list of common passwords")
    c.add_argument("--rules", action="store_true", help="also try Capitalised, l33t and suffixed variants")
    c.add_argument("--time-limit", type=float, default=60)
    c.set_defaults(fn=cmd_crack)

    b = sub.add_parser("bench", help="how fast each hash can be guessed")
    b.add_argument("--budget", type=float, default=0.4, help="seconds per algorithm")
    b.set_defaults(fn=cmd_bench)

    for name, fn in (("caesar", cmd_caesar), ("affine", cmd_affine)):
        s = sub.add_parser(name, help=f"{name} cipher: encrypt, decrypt, or break without the key")
        s.add_argument("action", choices=["encrypt", "decrypt", "break"])
        s.add_argument("text")
        if name == "caesar":
            s.add_argument("-k", "--key", type=int, help="shift")
        else:
            s.add_argument("-a", type=int, help="multiplier, coprime with 26")
            s.add_argument("-b", type=int, help="offset")
        s.add_argument("--lang", choices=sorted(classic.FREQUENCIES), default="en")
        s.add_argument("--top", type=int, default=3)
        s.set_defaults(fn=fn)

    r = sub.add_parser("rsa", help="keys, hybrid encryption and signatures")
    rs = r.add_subparsers(dest="action", required=True)
    k = rs.add_parser("keygen")
    k.add_argument("-o", "--out", type=Path, default=Path("keys"))
    k.add_argument("--name", default="id_rsa")
    k.add_argument("--bits", type=int, default=asym.KEY_BITS, choices=[2048, 3072, 4096])
    for action in ("encrypt", "decrypt", "sign", "verify"):
        a = rs.add_parser(action)
        a.add_argument("text", nargs="?")
        a.add_argument("-i", "--input", type=Path, help="file to read, - for stdin")
        if action in ("encrypt", "sign"):
            a.add_argument("-o", "--output", type=Path)
        if action == "encrypt":
            a.add_argument("--to", type=Path, required=True, help="recipient public key or certificate")
        if action in ("decrypt", "sign"):
            a.add_argument("--key", type=Path, required=True, help="your private key")
        if action == "verify":
            a.add_argument("--pub", type=Path, required=True, help="signer's public key or certificate")
            a.add_argument("--signature", type=Path, required=True)
    r.set_defaults(fn=cmd_rsa)

    ce = sub.add_parser("cert", help="self-signed X.509 certificates")
    cs = ce.add_subparsers(dest="action", required=True)
    cc = cs.add_parser("create")
    cc.add_argument("--key", type=Path, required=True)
    cc.add_argument("--cn", required=True, help="common name, e.g. localhost or alice")
    cc.add_argument("--org")
    cc.add_argument("--days", type=int, default=365)
    cc.add_argument("-o", "--output", type=Path, default=Path("cert.pem"))
    sh = cs.add_parser("show")
    sh.add_argument("path", type=Path)
    en = cs.add_parser("encrypt", help="encrypt for whoever owns this certificate")
    en.add_argument("path", type=Path)
    en.add_argument("text", nargs="?")
    en.add_argument("-i", "--input", type=Path)
    en.add_argument("-o", "--output", type=Path)
    ce.set_defaults(fn=cmd_cert)
    return p


def main(argv: list[str] | None = None, io: IO | None = None) -> int:
    args = build_parser().parse_args(argv)
    io = io or IO()
    if args.command in (None, "menu"):
        from .menu import Menu

        return Menu(io, accounts.AccountStore(args.home)).run()
    try:
        return args.fn(args, io)
    except (asym.CryptoError, OSError) as exc:
        fail(str(exc))
        return 1
    except KeyboardInterrupt:
        return 130
