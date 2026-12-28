# Keyfold

Post-quantum file sharing and digital signatures in a local Streamlit app. A sender encrypts a file for one recipient and signs the encrypted package. The recipient can verify the signature with the sender's public card before using a private key to decrypt it.

**Scope** | Educational prototype for a trusted, single-user computer. It uses standardized primitives through the Python cryptography library. Its application-specific file format has not been independently audited. Use sample files for demonstrations.

## 1. Start the app

On Windows with Python 3.12, double-click **run.bat**. It creates a virtual environment if needed, installs dependencies and opens Streamlit. If already running, use [the local dashboard](http://127.0.0.1:8501). Stop the server with Ctrl+C in its terminal.

For manual setup, open PowerShell in this folder and run

~~~powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install --only-binary=:all: -r requirements.txt
.\.venv\Scripts\python.exe -m streamlit run app.py
~~~

On Linux or macOS, use Python 3.12 with `python3.12 -m venv .venv` and substitute `.venv/bin/python` for the Windows executable. Use the project directory as the working directory so Streamlit reads the loopback-only configuration.

The footer reports the OpenSSL version used by the cryptography wheel. This project requires OpenSSL 3.5 or later and ML-KEM / ML-DSA support. No separate OpenSSL command-line installation is required.

## 2. Create two identities

1. In **Your keys**, choose **Create new**. Enter a unique passphrase of at least 12 characters twice and click **Generate keys**.
2. Save both downloads. The **.pqkey** file contains the encrypted private identity. Keep it and your passphrase private and backed up separately. There is no password recovery.
3. The **.pqpub** file contains both public keys. Exchange it with the other person. Compare the complete SHA-256 fingerprint independently, for example on a call. A filename or a card sent alongside a package does not prove identity.
4. For a single-computer demonstration, use two browser tabs. Create Alice in the first and Bob in the second. Save their files separately so you know whose keys you have. To reopen an identity after a refresh, select **Unlock existing** and enter its .pqkey file and passphrase.

## 3. Send as Alice

1. Unlock Alice's identity and open **Send**.
2. Upload a file up to 32 MiB and Bob's .pqpub card. Check the fingerprint with Bob and tick the confirmation.
3. Select **Encrypt & sign**. Download the .pqs package before leaving the tab.
4. Send the package through your preferred file-transfer channel. Bob also needs Alice's verified public card. The app provides downloadable packages and does not operate a relay or send email.

## 4. Receive as Bob

1. Unlock Bob's identity, open **Receive**, and select the .pqs package and Alice's .pqpub card.
2. Check the fingerprint with Alice and click **Verify signature**. This step also works without an unlocked identity.
3. With the correct recipient identity unlocked, click **Decrypt file** and download the recovered file. Compare the original and downloaded file with `Get-FileHash` if desired.
4. Return to **Your keys** and **Lock identity**. Clear downloaded files on shared computers. Signing authenticates the supplied bytes against a trusted key. It does not establish that a file is safe to open.

## 5. Run the comparison

Use **Benchmarks** to choose 3–20 trials, run the comparison and export tables. For a five-trial report on disk, run

~~~powershell
.\.venv\Scripts\python.exe -m keyfold.benchmark
~~~

The ignored `results/` directory receives operations.csv, keys.csv, files.csv and roundtrip.png. Pandas builds the tables and Matplotlib plots times and memory.

| Measurement | Classical | Post-quantum |
| --- | --- | --- |
| Exchange key generation | X25519 | ML-KEM-768 |
| Signing key generation | ECDSA P-256 | ML-DSA-65 |
| Establishment | Generate ephemeral key and exchange on both sides | Encapsulate and decapsulate |
| Signing and verification | ECDSA with SHA-256 | ML-DSA-65 |
| File protection | HKDF-SHA-256 and AES-256-GCM | HKDF-SHA-256 and AES-256-GCM |

- One warm-up precedes each median timing. Signing and verification use a 4 KiB message. Key sizes use DER SubjectPublicKeyInfo and unencrypted PKCS #8. Post-quantum private keys are encoded as seeds. These values are serialization sizes, distinct from expanded key sizes and runtime memory.
- Synthetic files of 1 KiB, 64 KiB, 1 MiB and 8 MiB are generated outside the timer. The full measurement covers a signed round trip and byte comparison. It excludes long-term identity creation, passphrase handling, network and disk I/O.
- Every suite and file size runs in a fresh worker. Peak resident memory includes the interpreter, native libraries, input and temporary buffers, including the warm-up. The system load and software versions affect results. Performance measurements do not quantify security.
- Classical operations are confined to the benchmark. The app accepts only the post-quantum package format.

## 6. Test and develop

~~~powershell
.\.venv\Scripts\python.exe -m pytest -q
~~~

Tests exercise key persistence, two identities in the dashboard, file recovery, signature and authentication failures, wrong parties, invalid filenames, benchmark charts and exports. GitHub Actions runs the test suite with Python 3.12.

| Step | Implementation |
| --- | --- |
| 1. Environment and identities | requirements.txt, run.bat, keyfold/keys.py |
| 2. ML-KEM-768 | Contact keys and the encapsulation in keyfold/package.py |
| 3. File encryption | HKDF, AES-GCM and filename encoding in keyfold/package.py |
| 4. ML-DSA-65 | Signature over the entire header and authenticated ciphertext |
| 5. Package exchange | seal, verify and recover in keyfold/package.py |
| 6. Benchmark study | keyfold/benchmark.py |
| 7. Dashboard | app.py, keyfold/style.css and keyfold/guide.svg |
| 8. Validation and GitHub | tests/ and .github/workflows/tests.yml |

## Format and trust boundaries

All byte lengths below describe the version 1 format. Independent keys are generated for key establishment and signing.

- **KFP1** public card contains a 1,184-byte ML-KEM public key followed by a 1,952-byte ML-DSA public key. Its SHA-256 digest identifies the full card.
- **KFK1** private backup contains a 16-byte random salt, a 12-byte nonce and two seeds (64 and 32 bytes) protected together by AES-256-GCM with a 16-byte tag. Scrypt uses N = 131072, r = 8 and p = 1. The header is authenticated as associated data.
- **KFS1** file header contains 32-byte sender and recipient fingerprints, the 1,088-byte encapsulation and a fresh 12-byte nonce. HKDF-SHA-256 derives a 32-byte key from the fresh shared secret with a versioned label and header as context. The header is also AES-GCM associated data. The encrypted payload includes one byte of filename length, UTF-8 filename and file contents. The 16-byte authentication tag is followed by a 3,309-byte signature covering everything before the signature.
- The receiver verifies against an external public card, checks the recipient, decapsulates, derives the same key and verifies the GCM tag before returning plaintext. File size and card fingerprints remain visible. The format provides no replay prevention, forward secrecy for a compromised recipient key or key revocation service.

The Python process handles unencrypted files, private keys and passphrases. Keep the server on loopback and use one trusted user per machine. Do not publish the Streamlit server for other people to upload secrets. Locking clears the app's identity references without guaranteeing secure memory erasure. The source repository excludes keys, packages, local environments and benchmark outputs.

### References

- [NIST FIPS 203 — ML-KEM](https://csrc.nist.gov/pubs/fips/203/final) and [NIST FIPS 204 — ML-DSA](https://csrc.nist.gov/pubs/fips/204/final)
- [PyCA ML-KEM](https://cryptography.io/en/latest/hazmat/primitives/asymmetric/mlkem/), [ML-DSA](https://cryptography.io/en/latest/hazmat/primitives/asymmetric/mldsa/), [AEAD](https://cryptography.io/en/latest/hazmat/primitives/aead/) and [key derivation](https://cryptography.io/en/latest/hazmat/primitives/key-derivation-functions/)
