"""Version 1 signed envelope. File metadata is inside the encrypted payload."""
import re
from os import urandom
from struct import Struct

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .keys import Contact, FileError, Identity

MAX_FILE = 32 * 1024**2
MAGIC = b"KFS1"
HEADER = Struct(">4s32s32s1088s12s")
SIGNATURE = 3309
MAX_PACKAGE = HEADER.size + MAX_FILE + 1 + 255 + 16 + SIGNATURE


def _name_bytes(name: str) -> bytes:
    raw = name.encode()
    if (not 1 <= len(raw) <= 255 or name.endswith((" ", "."))
            or re.search(r'[\x00-\x1f\x7f/\\:*?"<>|\u202a-\u202e\u2066-\u2069]', name)
            or re.fullmatch(r"CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9]", name.split(".")[0], re.I)):
        raise FileError("Choose a short, portable filename without paths or control characters.")
    return raw


def pack(name: str, data: bytes) -> bytes:
    if len(data) > MAX_FILE:
        raise FileError("Files must be 32 MiB or smaller.")
    raw = _name_bytes(name)
    return bytes([len(raw)]) + raw + data


def unpack(payload: bytes) -> tuple[str, bytes]:
    if not payload or not 0 < payload[0] < len(payload):
        raise FileError("Missing filename in package.")
    end = 1 + payload[0]
    try:
        name = payload[1:end].decode()
    except UnicodeDecodeError as exc:
        raise FileError("Invalid filename encoding.") from exc
    _name_bytes(name)
    if len(payload) - end > MAX_FILE:
        raise FileError("Recovered file exceeds 32 MiB.")
    return name, payload[end:]


def cipher(secret: bytes, header: bytes) -> AESGCM:
    key = HKDF(algorithm=hashes.SHA256(), length=32, salt=None,
               info=b"Keyfold/file/v1\0" + header).derive(secret)
    return AESGCM(key)


def seal(name: str, data: bytes, sender: Identity, recipient: Contact) -> bytes:
    payload = pack(name, data)
    try:
        secret, capsule = recipient.kem.encapsulate()
    except ValueError as exc:
        raise FileError("Invalid recipient key.") from exc
    nonce = urandom(12)
    header = HEADER.pack(MAGIC, sender.public.fingerprint, recipient.fingerprint, capsule, nonce)
    body = header + cipher(secret, header).encrypt(nonce, payload, header)
    return body + sender.signing.sign(body)


def verify(package: bytes, sender: Contact) -> bytes:
    """Return the signed recipient fingerprint only after successful verification."""
    if not (HEADER.size + 18 + SIGNATURE <= len(package) <= MAX_PACKAGE
            and package.startswith(MAGIC)):
        raise FileError("Invalid or incomplete Keyfold package.")
    try:
        sender.signing.verify(package[-SIGNATURE:], package[:-SIGNATURE])
    except InvalidSignature as exc:
        raise FileError("Signature failed. Check the sender card and file integrity.") from exc
    if package[4:36] != sender.fingerprint:
        raise FileError("The signed sender identity does not match this card.")
    return package[36:68]


def recover(package: bytes, sender: Contact, recipient: Identity) -> tuple[str, bytes]:
    if verify(package, sender) != recipient.public.fingerprint:
        raise FileError("This package is addressed to another identity.")
    header = package[:HEADER.size]
    _, _, _, capsule, nonce = HEADER.unpack(header)
    secret = recipient.kem.decapsulate(capsule)
    try:
        payload = cipher(secret, header).decrypt(nonce, package[HEADER.size:-SIGNATURE], header)
    except InvalidTag as exc:
        raise FileError("File authentication failed. No plaintext released.") from exc
    return unpack(payload)
