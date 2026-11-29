import json
import stat

import pytest

from securedata import accounts, asym, classic, cracking, hashing, policy

# --------------------------------------------------------------------------- policy


@pytest.mark.parametrize(
    "pw,missing",
    [
        ("Ab1!", "8 characters"),
        ("abcdefg1!", "uppercase"),
        ("ABCDEFG1!", "lowercase"),
        ("Abcdefgh!", "digit"),
        ("Abcdefgh1", "special"),
        ("Password123!", "well-known"),
        ("Azerty2024!", "well-known"),
    ],
)
def test_password_policy_rejects(pw, missing):
    result = policy.check_password(pw)
    assert not result.ok
    assert any(missing in p for p in result.problems)


def test_password_policy_accepts_and_checks_email():
    assert policy.check_password("Tunis-Rades-42").ok
    assert not policy.check_password("Mella7-Rocks!", email="mella7@example.com").ok


def test_email_validation():
    assert policy.normalize_email(" Alice@Example.COM ") == "alice@example.com"
    for bad in ("alice", "alice@", "@example.com", "a b@example.com"):
        with pytest.raises(ValueError):
            policy.normalize_email(bad)


# --------------------------------------------------------------------------- hashing


def test_fast_hashes_match_known_vectors():
    assert hashing.fast_hash("password", "md5") == "5f4dcc3b5aa765d61d8327deb882cf99"
    assert hashing.fast_hash("abc", "sha256").startswith("ba7816bf8f01cfea")


@pytest.mark.parametrize("algorithm", hashing.SLOW)
def test_password_hashes_are_salted_and_verify(algorithm):
    kw = {"iterations": 1000} if algorithm == "pbkdf2-sha256" else {"n": 2**10}
    a, b = hashing.hash_password("Secret-123", algorithm, **kw), hashing.hash_password("Secret-123", algorithm, **kw)
    assert a != b
    assert hashing.verify_password("Secret-123", a)
    assert not hashing.verify_password("secret-123", a)


@pytest.mark.parametrize("garbage", ["", "scrypt$", "md5$x$y$z", "scrypt$n=x$a$b", "pbkdf2-sha256$i=1$!!$!!"])
def test_verify_never_raises(garbage):
    assert hashing.verify_password("x", garbage) is False


def test_identify():
    assert hashing.identify("5f4dcc3b5aa765d61d8327deb882cf99") == ["md5"]
    assert "sha256" in hashing.identify("a" * 64)
    assert hashing.identify("not a hash") == []


# --------------------------------------------------------------------------- accounts


@pytest.fixture
def store(tmp_path, monkeypatch):
    monkeypatch.setattr(hashing, "SCRYPT_N", 2**10)  # keep tests fast
    now = [1_000_000.0]
    s = accounts.AccountStore(tmp_path / "home", clock=lambda: now[0])
    s.now = now
    return s


def test_register_and_login(store):
    store.register("Alice@Example.com", "Tunis-Rades-42")
    assert store.login("alice@example.com", "Tunis-Rades-42").ok
    assert not store.login("alice@example.com", "Tunis-Rades-43").ok
    assert not store.login("bob@example.com", "Tunis-Rades-42").ok


def test_password_never_stored_in_clear(store):
    store.register("alice@example.com", "Tunis-Rades-42")
    raw = store.path.read_text()
    assert "Tunis-Rades-42" not in raw
    assert json.loads(raw)["users"]["alice@example.com"]["hash"].startswith("scrypt$")
    assert stat.S_IMODE(store.path.stat().st_mode) == 0o600


def test_duplicate_and_weak_registration(store):
    store.register("alice@example.com", "Tunis-Rades-42")
    with pytest.raises(accounts.AccountError, match="already exists"):
        store.register("ALICE@example.com", "Another-Pass-9")
    with pytest.raises(accounts.AccountError, match="needs"):
        store.register("bob@example.com", "password")


def test_lockout_after_failures(store):
    store.register("alice@example.com", "Tunis-Rades-42")
    for _ in range(accounts.MAX_FAILURES):
        assert not store.login("alice@example.com", "nope").ok
    locked = store.login("alice@example.com", "Tunis-Rades-42")
    assert not locked.ok and "too many attempts" in locked.message
    store.now[0] += accounts.LOCKOUT_SECONDS + 1
    assert store.login("alice@example.com", "Tunis-Rades-42").ok


def test_unknown_user_message_is_the_same(store):
    store.register("alice@example.com", "Tunis-Rades-42")
    assert store.login("ghost@example.com", "x").message == store.login("alice@example.com", "x").message


def test_old_parameters_get_upgraded(store, monkeypatch):
    store.register("alice@example.com", "Tunis-Rades-42")
    monkeypatch.setattr(hashing, "SCRYPT_N", 2**11)
    assert store.login("alice@example.com", "Tunis-Rades-42").ok
    assert "n=2048" in json.loads(store.path.read_text())["users"]["alice@example.com"]["hash"]


# --------------------------------------------------------------------------- cracking


def test_crack_fast_hash_with_rules():
    digest = hashing.fast_hash("Sunshine2024", "sha256")
    assert cracking.crack(digest, cracking.wordlist()).found is None
    result = cracking.crack(digest, cracking.mutate(cracking.wordlist()))
    assert result.found == "Sunshine2024" and result.algorithm == "sha256"


def test_crack_salted_hash(monkeypatch):
    digest = hashing.hash_password("dragon", n=2**10)
    assert cracking.crack(digest, ["123456", "dragon"]).found == "dragon"


def test_crack_custom_wordlist(tmp_path):
    wl = tmp_path / "words.txt"
    wl.write_text("alpha\nbravo\ncharlie\n")
    assert cracking.crack(hashing.fast_hash("bravo", "md5"), cracking.wordlist(wl)).tried == 2


def test_unknown_hash_shape():
    with pytest.raises(ValueError):
        cracking.crack("xyz", ["a"])


def test_benchmark_shows_the_gap():
    rows = {r.algorithm: r.per_second for r in cracking.benchmark(["md5", "scrypt"], budget=0.2)}
    assert rows["md5"] > 100 * rows["scrypt"]


# --------------------------------------------------------------------------- classic ciphers

SAMPLE = "Security is not a product but a process, and it starts with knowing what to protect."


@pytest.mark.parametrize("shift", [1, 3, 13, 25, 29, -4])
def test_caesar_roundtrip(shift):
    assert classic.caesar_decrypt(classic.caesar_encrypt(SAMPLE, shift), shift) == SAMPLE


def test_caesar_keeps_case_and_punctuation():
    assert classic.caesar_encrypt("Hello, World!", 3) == "Khoor, Zruog!"


def test_affine_roundtrip_and_bad_key():
    for a in classic.VALID_A:
        assert classic.affine_decrypt(classic.affine_encrypt(SAMPLE, a, 7), a, 7) == SAMPLE
    with pytest.raises(ValueError, match="no inverse"):
        classic.affine_encrypt("x", 13, 1)


def test_break_caesar_and_affine():
    assert classic.break_caesar(classic.caesar_encrypt(SAMPLE, 11))[0].key == (11,)
    best = classic.break_affine(classic.affine_encrypt(SAMPLE, 7, 19))[0]
    assert best.key == (7, 19) and best.plaintext == SAMPLE


def test_break_french():
    text = "La cryptographie protege les messages contre les regards indiscrets depuis des siecles."
    assert classic.break_caesar(classic.caesar_encrypt(text, 5), "fr")[0].key == (5,)


# --------------------------------------------------------------------------- RSA and certificates


@pytest.fixture(scope="module")
def key():
    return asym.generate_key(2048)


def test_seal_roundtrip_long_message(key):
    message = ("x" * 5000).encode()  # far beyond what RSA-OAEP alone can take
    sealed = asym.seal(message, key.public_key())
    assert sealed.startswith(asym.BEGIN)
    assert asym.open_sealed(sealed, key) == message


def test_tampered_or_wrong_key_fails(key):
    sealed = asym.seal(b"hello", key.public_key())
    lines = sealed.splitlines()
    body = lines[1]
    lines[1] = body[:-4] + ("AAAA" if body[-4:] != "AAAA" else "BBBB")
    with pytest.raises(asym.CryptoError):
        asym.open_sealed("\n".join(lines), key)
    with pytest.raises(asym.CryptoError):
        asym.open_sealed(sealed, asym.generate_key(2048))


def test_sign_verify(key):
    sig = asym.sign(b"pay 10 EUR", key)
    assert asym.verify(b"pay 10 EUR", sig, key.public_key())
    assert not asym.verify(b"pay 1000 EUR", sig, key.public_key())
    assert not asym.verify(b"pay 10 EUR", "not base64!", key.public_key())


def test_keypair_files(tmp_path, key):
    priv, pub = asym.save_keypair(key, tmp_path / "k", "correct horse")
    assert b"ENCRYPTED" in priv.read_bytes()
    assert stat.S_IMODE(priv.stat().st_mode) == 0o600
    assert (
        asym.load_private_key(priv, "correct horse").public_key().public_numbers() == key.public_key().public_numbers()
    )
    with pytest.raises(asym.CryptoError):
        asym.load_private_key(priv, "wrong")
    with pytest.raises(asym.CryptoError):
        asym.save_keypair(key, tmp_path / "k2", "")
    assert asym.load_public_key(pub).public_numbers() == key.public_key().public_numbers()


def test_self_signed_certificate(tmp_path, key):
    cert = asym.self_signed_certificate(key, "localhost", days=30, organization="SecureData")
    info = asym.describe(cert)
    assert info.self_signed and info.valid_now
    assert "CN=localhost" in info.subject and info.subject == info.issuer
    path = tmp_path / "cert.pem"
    path.write_bytes(asym.cert_pem(cert))
    sealed = asym.seal(b"for the cert owner", asym.load_public_key(path))
    assert asym.open_sealed(sealed, key) == b"for the cert owner"
