"""RSA keys, hybrid encryption, signatures and self-signed certificates.

RSA-OAEP with a 3072-bit key can only encrypt about 318 bytes, so (like every real system)
messages are encrypted with a fresh AES-256-GCM key and only that key goes through RSA:

    -----BEGIN SECUREDATA MESSAGE-----
    base64( version:1 | key_len:2 | RSA-OAEP(aes_key) | nonce:12 | AES-GCM(ciphertext+tag) )
    -----END SECUREDATA MESSAGE-----
"""

from __future__ import annotations

import base64
import datetime as dt
import ipaddress
import os
import struct
import textwrap
from dataclasses import dataclass
from pathlib import Path

from cryptography import x509
from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.x509.oid import NameOID

KEY_BITS = 3072
VERSION = 1
BEGIN, END = "-----BEGIN SECUREDATA MESSAGE-----", "-----END SECUREDATA MESSAGE-----"
OAEP = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
PSS = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH)


class CryptoError(Exception):
    pass


# --------------------------------------------------------------------------- keys


def generate_key(bits: int = KEY_BITS) -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=bits)


def save_keypair(key: rsa.RSAPrivateKey, directory: Path, passphrase: str, name: str = "id_rsa") -> tuple[Path, Path]:
    """Private key encrypted with the passphrase (mode 600), public key next to it."""
    if not passphrase:
        raise CryptoError("refusing to write an unencrypted private key, give it a passphrase")
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    priv, pub = directory / f"{name}.pem", directory / f"{name}.pub.pem"
    pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.BestAvailableEncryption(passphrase.encode()),
    )
    fd = os.open(priv, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(pem)
    pub.write_bytes(public_pem(key.public_key()))
    return priv, pub


def public_pem(key: rsa.RSAPublicKey) -> bytes:
    return key.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)


def load_private_key(path: Path, passphrase: str) -> rsa.RSAPrivateKey:
    try:
        key = serialization.load_pem_private_key(path.read_bytes(), password=passphrase.encode() or None)
    except (ValueError, TypeError) as exc:
        raise CryptoError("could not open the private key (wrong passphrase?)") from exc
    if not isinstance(key, rsa.RSAPrivateKey):
        raise CryptoError("not an RSA private key")
    return key


def load_public_key(path: Path) -> rsa.RSAPublicKey:
    """Accepts a public key PEM or a certificate."""
    data = path.read_bytes()
    if b"BEGIN CERTIFICATE" in data:
        key = x509.load_pem_x509_certificate(data).public_key()
    else:
        key = serialization.load_pem_public_key(data)
    if not isinstance(key, rsa.RSAPublicKey):
        raise CryptoError("not an RSA public key")
    return key


def fingerprint(key: rsa.RSAPublicKey) -> str:
    der = key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    digest = hashes.Hash(hashes.SHA256())
    digest.update(der)
    return "SHA256:" + base64.b64encode(digest.finalize()).decode().rstrip("=")


# --------------------------------------------------------------------------- encryption


def seal(plaintext: bytes, recipient: rsa.RSAPublicKey) -> str:
    aes_key = AESGCM.generate_key(bit_length=256)
    nonce = os.urandom(12)
    wrapped = recipient.encrypt(aes_key, OAEP)
    body = struct.pack(">BH", VERSION, len(wrapped)) + wrapped + nonce + AESGCM(aes_key).encrypt(nonce, plaintext, None)
    return "\n".join([BEGIN, *textwrap.wrap(base64.b64encode(body).decode(), 64), END]) + "\n"


def open_sealed(armored: str, key: rsa.RSAPrivateKey) -> bytes:
    text = armored.strip()
    if not (text.startswith(BEGIN) and text.endswith(END)):
        raise CryptoError("not a SecureData message")
    try:
        body = base64.b64decode("".join(text[len(BEGIN) : -len(END)].split()), validate=True)
        version, key_len = struct.unpack(">BH", body[:3])
        if version != VERSION:
            raise CryptoError(f"unsupported message version {version}")
        wrapped = body[3 : 3 + key_len]
        nonce, ct = body[3 + key_len : 15 + key_len], body[15 + key_len :]
        aes_key = key.decrypt(wrapped, OAEP)
        return AESGCM(aes_key).decrypt(nonce, ct, None)
    except (ValueError, struct.error, InvalidTag) as exc:
        raise CryptoError("could not decrypt: wrong key, or the message was modified") from exc


# --------------------------------------------------------------------------- signatures


def sign(data: bytes, key: rsa.RSAPrivateKey) -> str:
    return base64.b64encode(key.sign(data, PSS, hashes.SHA256())).decode()


def verify(data: bytes, signature_b64: str, key: rsa.RSAPublicKey) -> bool:
    try:
        key.verify(base64.b64decode(signature_b64.strip(), validate=True), data, PSS, hashes.SHA256())
    except (InvalidSignature, ValueError):
        return False
    return True


# --------------------------------------------------------------------------- certificates


def self_signed_certificate(
    key: rsa.RSAPrivateKey, common_name: str, *, days: int = 365, organization: str | None = None
) -> x509.Certificate:
    attrs = [x509.NameAttribute(NameOID.COMMON_NAME, common_name)]
    if organization:
        attrs.insert(0, x509.NameAttribute(NameOID.ORGANIZATION_NAME, organization))
    name = x509.Name(attrs)
    try:
        san = x509.IPAddress(ipaddress.ip_address(common_name))
    except ValueError:
        san = x509.DNSName(common_name) if "." in common_name or common_name == "localhost" else None
    now = dt.datetime.now(dt.UTC)
    builder = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=1))
        .not_valid_after(now + dt.timedelta(days=days))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
    )
    if san is not None:
        builder = builder.add_extension(x509.SubjectAlternativeName([san]), critical=False)
    return builder.sign(key, hashes.SHA256())


@dataclass
class CertInfo:
    subject: str
    issuer: str
    serial: str
    not_before: dt.datetime
    not_after: dt.datetime
    key: str
    sha256: str
    self_signed: bool
    valid_now: bool


def describe(cert: x509.Certificate) -> CertInfo:
    pub = cert.public_key()
    try:
        cert.verify_directly_issued_by(cert)
        self_signed = True
    except (ValueError, TypeError, InvalidSignature):
        self_signed = False
    now = dt.datetime.now(dt.UTC)
    key_desc = f"RSA {pub.key_size}" if isinstance(pub, rsa.RSAPublicKey) else type(pub).__name__
    return CertInfo(
        subject=cert.subject.rfc4514_string(),
        issuer=cert.issuer.rfc4514_string(),
        serial=format(cert.serial_number, "x"),
        not_before=cert.not_valid_before_utc,
        not_after=cert.not_valid_after_utc,
        key=key_desc,
        sha256=cert.fingerprint(hashes.SHA256()).hex(":").upper(),
        self_signed=self_signed,
        valid_now=cert.not_valid_before_utc <= now <= cert.not_valid_after_utc,
    )


def cert_pem(cert: x509.Certificate) -> bytes:
    return cert.public_bytes(serialization.Encoding.PEM)


def load_cert(path: Path) -> x509.Certificate:
    return x509.load_pem_x509_certificate(path.read_bytes())
