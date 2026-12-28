"""Classical comparison code lives here only. User packages are always post-quantum."""
import json
import os
import statistics
import subprocess
import sys
from hashlib import sha256
from pathlib import Path
from time import perf_counter_ns

import psutil
from cryptography.hazmat.primitives import hashes, serialization as ser
from cryptography.hazmat.primitives.asymmetric import ec, x25519
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey

from .keys import Identity, engine
from .package import cipher, pack, recover, seal, unpack

SUITES = ("Classical", "Post-quantum")
SIZES = (1024, 64 * 1024, 1024**2, 8 * 1024**2)
ECDSA = ec.ECDSA(hashes.SHA256())
XKey = x25519.X25519PrivateKey


def _establish(receiver, public, pq):
    if pq:
        secret, capsule = public.encapsulate()
        recovered = receiver.decapsulate(capsule)
    else:
        ephemeral = XKey.generate()
        secret = ephemeral.exchange(public)
        recovered = receiver.exchange(ephemeral.public_key())
    if secret != recovered:
        raise RuntimeError("Shared secret mismatch")


def _measure(action, trials):
    action()  # warm-up
    samples = []
    for _ in range(trials):
        start = perf_counter_ns()
        action()
        samples.append((perf_counter_ns() - start) / 1e6)
    return statistics.median(samples)


def primitives(pq, trials):
    kem = MLKEM768PrivateKey.generate if pq else XKey.generate
    sign_key = MLDSA65PrivateKey.generate if pq else lambda: ec.generate_private_key(ec.SECP256R1())
    receiver, sender = kem(), sign_key()
    public, verifier = receiver.public_key(), sender.public_key()
    message = bytes(4096)
    args = () if pq else (ECDSA,)
    signature = sender.sign(message, *args)
    tasks = {
        "Exchange key generation": kem,
        "Signing key generation": sign_key,
        "Key establishment": lambda: _establish(receiver, public, pq),
        "Sign": lambda: sender.sign(message, *args),
        "Verify": lambda: verifier.verify(signature, message, *args),
    }
    times = [{"Suite": SUITES[pq], "Operation": label, "Median (ms)": _measure(fn, trials)}
             for label, fn in tasks.items()]
    names = ("ML-KEM-768", "ML-DSA-65") if pq else ("X25519", "ECDSA P-256")
    sizes = []
    for name, key in zip(names, (receiver, sender)):
        pub = key.public_key().public_bytes(ser.Encoding.DER, ser.PublicFormat.SubjectPublicKeyInfo)
        priv = key.private_bytes(ser.Encoding.DER, ser.PrivateFormat.PKCS8, ser.NoEncryption())
        sizes.append({"Suite": SUITES[pq], "Algorithm": name,
                      "Public (B)": len(pub), "Private (B)": len(priv)})
    return times, sizes


def _classical_pair():
    # Equivalent one-use X25519 exchange and signed AES-GCM envelope, for timing only.
    def identity():
        return XKey.generate(), ec.generate_private_key(ec.SECP256R1())

    def fingerprint(pair):
        return sha256(pair[0].public_key().public_bytes_raw() + pair[1].public_key().public_bytes(
            ser.Encoding.X962, ser.PublicFormat.UncompressedPoint)).digest()

    sender, receiver = identity(), identity()
    recipient_key, verify_key = receiver[0].public_key(), sender[1].public_key()

    def round_trip(data):
        payload = pack("sample.bin", data)
        ephemeral, nonce = XKey.generate(), os.urandom(12)
        secret = ephemeral.exchange(recipient_key)
        header = (b"KFC1" + fingerprint(sender) + fingerprint(receiver)
                  + ephemeral.public_key().public_bytes_raw() + nonce)
        body = header + cipher(secret, header).encrypt(nonce, payload, header)
        signature = sender[1].sign(body, ECDSA)
        blob = body + signature + bytes([len(signature)])

        end = len(blob) - 1 - blob[-1]
        verify_key.verify(blob[end:-1], blob[:end], ECDSA)
        if blob[4:68] != fingerprint(sender) + fingerprint(receiver):
            raise RuntimeError("Benchmark identity mismatch")
        peer = x25519.X25519PublicKey.from_public_bytes(blob[68:100])
        shared = receiver[0].exchange(peer)
        return unpack(cipher(shared, blob[:112]).decrypt(blob[100:112], blob[112:end], blob[:112]))

    return round_trip


def _pq_pair():
    sender, receiver = Identity.generate(), Identity.generate()
    contact, verifier = receiver.public, sender.public

    def round_trip(data):
        return recover(seal("sample.bin", data, sender, contact), verifier, receiver)

    return round_trip


def _peak_mib():
    if sys.platform == "win32":
        return psutil.Process().memory_info().peak_wset / 1024**2
    import resource
    peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    return peak / (1024**2 if sys.platform == "darwin" else 1024)


def _worker(pq, size, trials):
    action = _pq_pair() if pq else _classical_pair()
    data = os.urandom(size)

    def checked():
        if action(data) != ("sample.bin", data):
            raise RuntimeError("File round trip failed")

    median = _measure(checked, trials)
    return {"Suite": SUITES[pq], "File (KiB)": size // 1024,
            "Median (ms)": median, "Peak RSS (MiB)": _peak_mib()}


def run(trials=5, sizes=SIZES, progress=None):
    import pandas as pd

    engine()
    if not 1 <= trials <= 50 or not sizes or not set(sizes).issubset(SIZES):
        raise ValueError("Unsupported benchmark settings")
    times, keys, files = [], [], []
    for pq in (False, True):
        timings, lengths = primitives(pq, trials)
        times.extend(timings)
        keys.extend(lengths)
    for size in sizes:
        for pq in (False, True):
            # A fresh process isolates the high-water memory counter for each measurement.
            out = subprocess.check_output(
                [sys.executable, "-m", "keyfold.benchmark", "--worker", str(int(pq)),
                 str(size), str(trials)], cwd=Path(__file__).resolve().parents[1], timeout=180,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
            files.append(json.loads(out))
            if progress:
                progress(len(files) / (2 * len(sizes)))
    return {name: pd.DataFrame(rows) for name, rows in
            (("operations", times), ("keys", keys), ("files", files))}


def chart(files):
    from matplotlib.figure import Figure
    fig = Figure(figsize=(9, 3.5), layout="constrained")
    for ax, metric in zip(fig.subplots(1, 2), ("Median (ms)", "Peak RSS (MiB)")):
        for suite, color in zip(SUITES, ("#6863b8", "#087763")):
            group = files[files["Suite"] == suite]
            ax.plot([str(k) for k in group["File (KiB)"]], group[metric],
                    marker="o", linewidth=2, color=color, label=suite)
        ax.set(title=metric, xlabel="File size (KiB)", ylim=(0, None))
        ax.grid(axis="y", color="#e2eae7")
        ax.spines[["top", "right", "left"]].set_visible(False)
        ax.legend(frameon=False, fontsize=8)
    return fig


if __name__ == "__main__":
    if sys.argv[1:2] == ["--worker"]:
        print(json.dumps(_worker(bool(int(sys.argv[2])), int(sys.argv[3]), int(sys.argv[4]))))
    else:
        output = Path("results")
        output.mkdir(exist_ok=True)
        report = run()
        for label, table in report.items():
            table.to_csv(output / f"{label}.csv", index=False)
            print(table.to_string(index=False))
        chart(report["files"]).savefig(output / "roundtrip.png", dpi=160)
        print(engine())
