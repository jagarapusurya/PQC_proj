"""A public contact card and a passphrase-encrypted private identity."""
from dataclasses import dataclass
from hashlib import sha256
from os import urandom

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.backends.openssl.backend import backend
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey, MLDSA65PublicKey
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey, MLKEM768PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

PUBLIC = b"KFP1"
PRIVATE = b"KFK1"


class FileError(ValueError):
    """A validation failure suitable for display to a user."""


def engine():
    if backend.openssl_version_number() < 0x30500000:
        raise RuntimeError("OpenSSL 3.5+ required. Install the cryptography binary wheel.")
    return backend.openssl_version_text()


def _wrapping_key(password: str, salt: bytes) -> bytes:
    return Scrypt(salt=salt, length=32, n=2**17, r=8, p=1).derive(password.encode())


@dataclass(frozen=True)
class Contact:
    kem: MLKEM768PublicKey
    signing: MLDSA65PublicKey

    def export(self) -> bytes:
        return PUBLIC + self.kem.public_bytes_raw() + self.signing.public_bytes_raw()

    @property
    def fingerprint(self) -> bytes:
        return sha256(self.export()).digest()

    @classmethod
    def load(cls, card: bytes):
        if len(card) != 4 + 1184 + 1952 or not card.startswith(PUBLIC):
            raise FileError("Choose a valid Keyfold public card (.pqpub).")
        try:
            return cls(MLKEM768PublicKey.from_public_bytes(card[4:1188]),
                       MLDSA65PublicKey.from_public_bytes(card[1188:]))
        except ValueError as exc:
            raise FileError("The public card contains an invalid key.") from exc


@dataclass(frozen=True)
class Identity:
    kem: MLKEM768PrivateKey
    signing: MLDSA65PrivateKey

    @classmethod
    def generate(cls):
        engine()
        return cls(MLKEM768PrivateKey.generate(), MLDSA65PrivateKey.generate())

    @property
    def public(self):
        return Contact(self.kem.public_key(), self.signing.public_key())

    def lock(self, password: str) -> bytes:
        if len(password.strip()) < 12:
            raise FileError("Use a passphrase with at least 12 characters.")
        salt, nonce = urandom(16), urandom(12)
        header = PRIVATE + salt + nonce
        seeds = self.kem.private_bytes_raw() + self.signing.private_bytes_raw()
        return header + AESGCM(_wrapping_key(password, salt)).encrypt(nonce, seeds, header)

    @classmethod
    def unlock(cls, blob: bytes, password: str):
        if len(blob) != 32 + 96 + 16 or not blob.startswith(PRIVATE):
            raise FileError("Choose a valid Keyfold private key file (.pqkey).")
        try:
            cipher = AESGCM(_wrapping_key(password, blob[4:20]))
            seeds = cipher.decrypt(blob[20:32], blob[32:], blob[:32])
        except InvalidTag as exc:
            raise FileError("Incorrect passphrase or damaged private key file.") from exc
        return cls(MLKEM768PrivateKey.from_seed_bytes(seeds[:64]),
                   MLDSA65PrivateKey.from_seed_bytes(seeds[64:]))
