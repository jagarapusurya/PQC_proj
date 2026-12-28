import pytest

from keyfold.keys import Contact, FileError, Identity, engine
from keyfold.package import HEADER, SIGNATURE, recover, seal, verify


@pytest.fixture(scope="module")
def pair():
    return Identity.generate(), Identity.generate()


@pytest.mark.parametrize("data", [b"", bytes(range(256)), b"x" * 1024**2])
def test_file_round_trip(pair, data):
    sender, receiver = pair
    name = "résumé-文件.bin"
    card = Contact.load(receiver.public.export())
    blob = seal(name, data, sender, card)
    assert name.encode() not in blob
    assert blob != seal(name, data, sender, card)
    assert verify(blob, sender.public) == card.fingerprint
    assert recover(blob, sender.public, receiver) == (name, data)
    assert engine().startswith("OpenSSL")


def test_identity_backup(pair):
    sender, receiver = pair
    password = "different words in a long phrase"
    locked = receiver.lock(password)
    restored = Identity.unlock(locked, password)
    assert restored.public.export() == receiver.public.export()
    blob = seal("a", b"hello", restored, sender.public)
    assert recover(blob, receiver.public, sender) == ("a", b"hello")
    for bad, phrase in [(locked, "wrong"), (locked[:-1], password),
                        (locked[:-1] + bytes([locked[-1] ^ 1]), password)]:
        with pytest.raises(FileError):
            Identity.unlock(bad, phrase)
    with pytest.raises(FileError):
        receiver.lock("tiny")
    with pytest.raises(FileError):
        Contact.load(locked)


def test_wrong_parties_and_incomplete_file(pair):
    sender, receiver = pair
    blob = seal("test.txt", b"hello", sender, receiver.public)
    with pytest.raises(FileError, match="Signature"):
        verify(blob, receiver.public)
    with pytest.raises(FileError, match="another identity"):
        recover(blob, sender.public, sender)
    for damaged in [b"", blob[1:], blob[:-1], blob + b"extra"]:
        with pytest.raises(FileError):
            recover(damaged, sender.public, receiver)


@pytest.mark.parametrize("position", [0, 4, 36, 70, HEADER.size-1, HEADER.size, -SIGNATURE-1, -1])
def test_modified_package_rejected_before_decryption(pair, position, monkeypatch):
    sender, receiver = pair
    damaged = bytearray(seal("test.txt", b"hello", sender, receiver.public))
    damaged[position] ^= 1
    monkeypatch.setattr("keyfold.package.cipher", lambda *_: pytest.fail("Premature decryption"))
    with pytest.raises(FileError):
        recover(bytes(damaged), sender.public, receiver)


def test_authenticated_encryption_is_checked(pair):
    sender, receiver = pair
    blob = seal("test.txt", b"hello", sender, receiver.public)
    body = bytearray(blob[:-SIGNATURE])
    body[-1] ^= 1
    signed = bytes(body) + sender.signing.sign(bytes(body))
    with pytest.raises(FileError, match="authentication"):
        recover(signed, sender.public, receiver)


@pytest.mark.parametrize("name", ["", "x" * 256, "../secret", "a\\b", "NUL.txt", "a:b", "a\0b"])
def test_bad_names(pair, name):
    with pytest.raises(FileError):
        seal(name, b"", pair[0], pair[1].public)
