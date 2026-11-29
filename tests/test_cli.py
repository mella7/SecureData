"""The command line and the interactive menu, driven with scripted input."""

import pytest

from securedata import accounts, cli, hashing, ui
from securedata.menu import Menu


class Script(ui.IO):
    def __init__(self, *answers):
        self.answers = list(answers)

    def ask(self, prompt, choices=None, default=None):
        answer = self.answers.pop(0)
        if answer == "" and default is not None:
            return default
        if choices:
            assert answer.lower() in [c.lower() for c in choices], (prompt, answer, choices)
        return answer

    def secret(self, prompt):
        return self.answers.pop(0)


@pytest.fixture(autouse=True)
def fast(monkeypatch):
    monkeypatch.setattr(hashing, "SCRYPT_N", 2**10)
    ui.console.width = 140


def run(capsys, *argv, io=None):
    code = cli.main(list(argv), io=io or Script())
    return code, capsys.readouterr().out


def test_hash_all(capsys):
    code, out = run(capsys, "hash", "password", "--all")
    assert code == 0
    assert "5f4dcc3b5aa765d61d8327deb882cf99" in out and "scrypt$" in out


def test_crack(capsys):
    code, out = run(capsys, "crack", hashing.fast_hash("Dragon123", "md5"), "--rules")
    assert code == 0 and "Dragon123" in out
    code, out = run(capsys, "crack", hashing.fast_hash("x7#Qp!vR2m", "sha1"))
    assert code == 1 and "not found" in out


def test_caesar_and_affine_cli(capsys):
    assert run(capsys, "caesar", "encrypt", "attack at dawn", "-k", "3")[1].strip() == "dwwdfn dw gdzq"
    _, out = run(capsys, "affine", "break", "Ihhwvdmhm wv ipfj wv ipf ndwqjm")
    assert "a=" in out
    assert run(capsys, "affine", "encrypt", "x", "-a", "2", "-b", "1")[0] == 2


def test_rsa_and_cert_files(tmp_path, capsys):
    io = Script("pass phrase", "pass phrase")
    assert run(capsys, "rsa", "keygen", "-o", str(tmp_path), "--bits", "2048", io=io)[0] == 0
    priv, pub = tmp_path / "id_rsa.pem", tmp_path / "id_rsa.pub.pem"

    sealed = tmp_path / "msg.txt"
    assert run(capsys, "rsa", "encrypt", "top secret", "--to", str(pub), "-o", str(sealed))[0] == 0
    code, out = run(capsys, "rsa", "decrypt", "-i", str(sealed), "--key", str(priv), io=Script("pass phrase"))
    assert code == 0 and "top secret" in out

    sig = tmp_path / "sig"
    run(capsys, "rsa", "sign", "invoice #42", "--key", str(priv), "-o", str(sig), io=Script("pass phrase"))
    assert run(capsys, "rsa", "verify", "invoice #42", "--pub", str(pub), "--signature", str(sig))[0] == 0
    assert run(capsys, "rsa", "verify", "invoice #43", "--pub", str(pub), "--signature", str(sig))[0] == 1

    cert = tmp_path / "cert.pem"
    code, out = run(
        capsys, "cert", "create", "--key", str(priv), "--cn", "localhost", "-o", str(cert), io=Script("pass phrase")
    )
    assert code == 0 and "self-signed" in out
    code, _ = run(capsys, "cert", "encrypt", str(cert), "hi", "-o", str(tmp_path / "c.txt"))
    assert code == 0


def test_wrong_passphrase_is_a_clean_error(tmp_path, capsys):
    run(capsys, "rsa", "keygen", "-o", str(tmp_path), "--bits", "2048", io=Script("right", "right"))
    code, out = run(capsys, "rsa", "sign", "x", "--key", str(tmp_path / "id_rsa.pem"), io=Script("wrong"))
    assert code == 1 and "wrong passphrase" in out


def test_menu_full_flow(tmp_path, capsys):
    store = accounts.AccountStore(tmp_path)
    io = Script(
        # login before registering fails
        "2", "alice@example.com", "Tunis-Rades-42",
        # register: bad email, weak password, mismatch, then good
        "1", "alice", "alice@example.com", "weak", "Tunis-Rades-42", "nope", "Tunis-Rades-42", "Tunis-Rades-42",
        "2", "alice@example.com", "Tunis-Rades-42",
        # hashing: salted twice, back
        "a", "password1", "b", "d",
        # RSA: encrypt without key, keygen, encrypt, decrypt, sign, verify tampered, back
        "b", "b", "a", "key pass", "b", "meet at 6", "c", "d", "pay 10", "e", "pay 99", "f",
        # certificate and encrypt with it
        "c", "b", "", "c", "hello cert", "d",
        # classic: break a Caesar text
        "d", "c", "Wkh txlfn eurzq ira mxpsv ryhu wkh odcb grj", "en", "d",
        "l", "q",
    )  # fmt: skip
    assert Menu(io, store).run() == 0
    out = capsys.readouterr().out
    assert "Register first" in out
    assert "needs" in out and "passwords don't match" in out
    assert "account created" in out and "welcome back" in out
    assert out.count("scrypt$") == 2
    assert "generate a key pair first" in out
    assert "meet at 6" in out and "does NOT match" in out
    assert "CN=alice@example.com" in out and "hello cert" in out
    assert "The quick brown fox jumps over the lazy dog" in out
    assert not io.answers


def test_menu_dictionary_attack(tmp_path, capsys):
    store = accounts.AccountStore(tmp_path)
    store.register("bob@example.com", "Tunis-Rades-42")
    io = Script("2", "bob@example.com", "Tunis-Rades-42", "a", "123456!", "c", "d", "l", "q")
    Menu(io, store).run()
    out = capsys.readouterr().out
    assert out.count("cracked: 123456!") == 3  # md5, sha256, and scrypt with the tiny test cost factor
