# SecureData

[![ci](https://github.com/mella7/SecureData/actions/workflows/ci.yml/badge.svg)](https://github.com/mella7/SecureData/actions/workflows/ci.yml)

A small crypto lab for the terminal. Register and log in the right way, hash things, watch a dictionary attack tear through MD5 and stall on scrypt, break Caesar and affine ciphers without the key, and do real RSA encryption, signatures and self-signed certificates.

It started as a Python course assignment at TEK-UP in 2023. This version keeps the same exercises and does each one the way you'd actually want it done, with tests.

![Dictionary attack against the same password stored three ways](docs/attack.svg)

## Install

```bash
git clone https://github.com/mella7/SecureData.git && cd SecureData
python3 -m venv .venv && . .venv/bin/activate
pip install -e .
securedata            # interactive menu
securedata --help     # or use the commands directly
```

Python 3.12 or newer. Dependencies are `cryptography`, `email-validator` and `rich`, declared in `pyproject.toml`. The `requirements.txt` next to it is the original file from 2023, left exactly as it was uploaded.

## What's in it

### Accounts

`securedata register` / `securedata login`, or options 1 and 2 in the menu.

- Email checked with `email-validator`, password typed hidden.
- Password policy from the assignment (8+ characters, upper, lower, digit, special), plus two rules the assignment didn't have: it can't be on the built-in list of common passwords (so `Password123!` is refused even though it ticks every box) and it can't contain your email name.
- Stored as salted **scrypt** (`n=32768, r=8, p=1`), in `~/.securedata/accounts.json` with mode 600, written atomically.
- 5 wrong passwords lock the account for a minute. An unknown email takes as long as a wrong password and gets the same message, so the login can't be used to find out who's registered.
- Hashes carry their parameters, so when the cost goes up, old accounts are upgraded on their next login.

### Hashing and cracking

```bash
securedata hash "hello" --all                # md5, sha1, sha256, sha512, sha3-256, blake2b, scrypt, pbkdf2
securedata crack <hash> --rules              # dictionary attack, algorithm guessed from the hash's shape
securedata crack <hash> -w rockyou.txt       # your own wordlist
securedata bench                             # guesses per second for each algorithm
```

`--rules` tries what real crackers try first: `Capitalised`, `UPPER`, `l33t`, and endings like `1`, `123`, `!`, `2024`. That's how `P@ssw0rd2024` falls in a hundredth of a second:

![Cracking a SHA-256 password hash](docs/crack.svg)

The benchmark puts numbers on why passwords need a slow hash. Same machine, same Python, about a hundred thousand times fewer guesses per second:

![Guessing speed per algorithm](docs/bench.svg)

### Classic ciphers, and breaking them

```bash
securedata caesar encrypt "attack at dawn" -k 3
securedata affine encrypt "attack at dawn" -a 5 -b 8
securedata caesar break "Wkh hqhpb nqrzv wkh vbvwhp"
securedata affine break "<ciphertext>" --lang fr
```

Breaking tries every key (25 for Caesar, 312 for affine) and ranks the outputs by how close their letter frequencies are to English or French (chi-squared), with a nudge for recognised common words, which keeps short messages from going wrong.

![Breaking a Caesar cipher](docs/break.svg)

### RSA and certificates

```bash
securedata rsa keygen -o keys                                   # 3072-bit, private key encrypted with a passphrase
securedata rsa encrypt "meet at 6" --to keys/id_rsa.pub.pem -o msg.txt
securedata rsa decrypt -i msg.txt --key keys/id_rsa.pem
securedata rsa sign -i report.pdf --key keys/id_rsa.pem -o report.sig
securedata rsa verify -i report.pdf --pub keys/id_rsa.pub.pem --signature report.sig

securedata cert create --key keys/id_rsa.pem --cn localhost -o cert.pem
securedata cert show cert.pem
securedata cert encrypt cert.pem "only the key owner can read this"
```

RSA-OAEP can only encrypt about 318 bytes with a 3072-bit key, so encryption is hybrid, like PGP or TLS: a fresh AES-256-GCM key encrypts the message and RSA-OAEP only wraps that key. Any length works, and a modified message fails to decrypt instead of decrypting to garbage. Signatures are RSA-PSS with SHA-256. Private keys are never written unencrypted. Set `SECUREDATA_PASSPHRASE` to script these commands.

### The menu

Running `securedata` with no arguments follows the original assignment: register, log in, then

- **A: Hashing**: SHA-256, a salted hash (shown twice to see the salt change the output), and a dictionary attack against your word stored as MD5, SHA-256 and scrypt side by side
- **B: RSA**: generate a key pair to files, encrypt, decrypt, sign, verify (edit the message to watch verification fail)
- **C: Certificates**: key pair, self-signed certificate, encrypt with the certificate
- **D: Classic ciphers**: Caesar and affine, and breaking them

## Tests

```bash
pip install -e ".[dev]"
pytest          # 51 tests, including the whole menu driven with scripted input
ruff check .
```

CI runs lint, tests on Python 3.12 and 3.13, `pip-audit`, and a quick smoke test of the CLI. Actions are pinned to commit SHAs.

## From the 2023 version

| | 2023 | Now |
|---|---|---|
| Stored passwords | `Login&password: alice&Secret1!` in clear text in `Authentification.txt` | Salted scrypt, file mode 600, atomic writes |
| Login | Plain string compare, no limit on attempts | Constant-time compare, lockout, no account enumeration |
| Password rules | Asked for but not enforced | Enforced, plus a common-password check |
| Hashing | MD5, SHA-256, BLAKE2b of a hardcoded word list | Any input, 8 algorithms, with the difference between fast and slow hashes measured |
| "Cracking" | Compared a fixed list of hashes against MD5 only | Dictionary attack with mangling rules, any wordlist, auto-detected algorithm |
| Ciphers | Caesar and affine | Same, plus breaking both without the key, in English or French |
| RSA | 2048-bit keys written unencrypted on every menu visit, raw OAEP limited to short messages | 3072-bit, passphrase-protected keys, hybrid encryption for any size, PSS signatures |
| Certificates | Part of the assignment, never implemented | Self-signed X.509 with SAN, inspection, encryption to a certificate |
| Menus | Recursive calls between menus, so the call stack grew with every "back" | A loop per menu |
| Tests | None | 51 |

## License

MIT
