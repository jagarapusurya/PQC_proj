"""Run locally with python -m streamlit run app.py."""
from base64 import b64encode
from pathlib import Path

import streamlit as st

from keyfold import benchmark
from keyfold.keys import Contact, FileError, Identity, engine
from keyfold.package import recover, seal, verify

ASSETS = Path(__file__).parent / "keyfold"
st.set_page_config(page_title="Keyfold · Secure file sharing", page_icon="🔐", layout="wide")
st.html(ASSETS / "style.css")
state = st.session_state
version = engine()


def title(heading, body):
    st.html(f'<div class="k-title">{heading}</div><div class="k-sub">{body}</div>')


def illustration(filename, css_class):
    encoded = b64encode((ASSETS / filename).read_bytes()).decode("ascii")
    return f'<img alt="" class="{css_class}" src="data:image/svg+xml;base64,{encoded}">'


def guide(heading, steps):
    with st.container(key="guide"):
        art = illustration("guide.svg", "k-art")
        items = "".join(f'<div class="k-step"><span class="k-num">{i}</span>'
                        f'<div><b>{name}</b> {text}</div></div>'
                        for i, (name, text) in enumerate(steps, 1))
        st.html(f'{art}<div class="k-copy"><div class="k-card">{heading}</div>{items}</div>')


def clear_output():
    for item in ("sealed", "opened", "verified", "trust"):
        state.pop(item, None)


def lock():
    clear_output()
    state.pop("identity", None)
    state.pop("backup", None)


def download(label, data, name, primary=False):
    st.download_button(label, data, name, "application/octet-stream", on_click="ignore",
                       type="primary" if primary else "secondary", width="stretch",
                       icon=":material/download:")


def fingerprint(value):
    st.caption("SHA-256 fingerprint")
    st.code(value.hex(), language=None, wrap_lines=True)


def keys():
    title("Your keys", "Create or unlock an identity to sign outgoing files and decrypt incoming ones.")
    left, right = st.columns([1.35, 1], gap="large")
    with left, st.container(key="editor"):
        if "identity" in state:
            card = state.identity.public
            prefix = card.fingerprint.hex()[:12]
            st.html('<div class="k-card">Identity unlocked</div>')
            fingerprint(card.fingerprint)
            st.warning("Save your private key before leaving. You need it and your passphrase to reopen this identity.")
            download("Save private key · .pqkey", state.backup, f"{prefix}.pqkey", True)
            download("Save public card · .pqpub", card.export(), f"{prefix}.pqpub")
            st.button("Lock identity", icon=":material/lock:", on_click=lock, width="stretch")
        else:
            mode = st.segmented_control("Identity", ["Create new", "Unlock existing"],
                                        default="Create new", required=True, width="stretch",
                                        label_visibility="collapsed")
            new = mode == "Create new"
            st.html('<div class="k-card">' + ("Create an identity" if new else "Unlock your identity") + '</div>')
            if new:
                st.caption("Choose at least 12 characters. A lost passphrase cannot be reset.")
            else:
                private = st.file_uploader("Your private key", type="pqkey", max_upload_size=1)
            with st.form("new" if new else "unlock", clear_on_submit=True, border=False):
                password = st.text_input("Passphrase", type="password", max_chars=1024)
                if new:
                    confirm = st.text_input("Confirm passphrase", type="password", max_chars=1024)
                submit = st.form_submit_button("Generate keys" if new else "Unlock identity",
                                               icon=":material/key:", type="primary", width="stretch")
            if submit:
                if new:
                    if password != confirm:
                        raise FileError("The passphrases do not match.")
                    user = Identity.generate()
                    backup = user.lock(password)
                else:
                    if private is None:
                        raise FileError("Select your private key file first.")
                    backup = private.getvalue()
                    user = Identity.unlock(backup, password)
                state.identity, state.backup = user, backup
                clear_output()
                st.rerun()
            st.caption(":material/lock:  Keys stay in this local session until you lock or reload.")
    with right:
        guide("How sharing works", [
            ("Save your private key.", "Keep the .pqkey file and your passphrase secret."),
            ("Exchange public cards.", "Share .pqpub files and compare fingerprints over a trusted channel."),
            ("Send a signed package.", "The recipient verifies and decrypts the .pqs file on their device."),
        ])


def choose_contact(role):
    item = st.file_uploader(f"{role}’s public card", type="pqpub", key=f"{role}_card",
                            on_change=clear_output, max_upload_size=1)
    if item is None:
        return None
    contact = Contact.load(item.getvalue())
    fingerprint(contact.fingerprint)
    if st.checkbox(f"I checked this fingerprint with the {role.lower()}.", key="trust"):
        return contact
    return None


def send():
    title("Encrypt & sign", "Make a signed package that only the intended recipient can open.")
    if "identity" not in state:
        st.info("Create or unlock your identity in Your keys to send a file.")
        return
    left, right = st.columns([1.35, 1], gap="large")
    with left, st.container(key="editor"):
        item = st.file_uploader("File to encrypt", max_upload_size=32, on_change=clear_output)
        recipient = choose_contact("Recipient")
        if st.button("Encrypt & sign", type="primary", width="stretch", icon=":material/lock:",
                     disabled=item is None or recipient is None):
            state.sealed = seal(item.name, item.getvalue(), state.identity, recipient)
        if "sealed" in state and recipient is not None:
            st.success("Package ready. Send it with your public card.")
            download("Download signed package", state.sealed, "transfer.pqs", True)
            card = state.identity.public
            download("Download your public card", card.export(), card.fingerprint.hex()[:12] + ".pqpub")
    with right:
        guide("Before you send", [
            ("Choose a file.", "The contents and filename are encrypted together."),
            ("Check the recipient.", "Compare all 64 fingerprint characters by phone or in person."),
            ("Share the package.", "Deliver the .pqs file and your .pqpub card. Keep your .pqkey private."),
        ])


def receive():
    title("Verify & decrypt", "Check the sender’s signature before recovering the original file.")
    left, right = st.columns([1.35, 1], gap="large")
    with left, st.container(key="editor"):
        item = st.file_uploader("Signed package", type="pqs", on_change=clear_output)
        sender = choose_contact("Sender")
        if st.button("Verify signature", type="primary", width="stretch", icon=":material/verified:",
                     disabled=item is None or sender is None):
            state.verified = verify(item.getvalue(), sender)
        if "verified" in state and sender is not None:
            st.success("Signature valid for the selected public card.")
            if "identity" not in state:
                st.info("Unlock the recipient identity in Your keys, then return and verify again.")
            elif state.identity.public.fingerprint != state.verified:
                st.warning("The unlocked identity is not the recipient.")
            else:
                if st.button("Decrypt file", icon=":material/lock_open:", width="stretch"):
                    state.opened = recover(item.getvalue(), sender, state.identity)
                if "opened" in state:
                    name, data = state.opened
                    st.text(f"{name}  ·  {len(data):,} bytes")
                    download("Download original file", data, name, True)
    with right:
        guide("Opening a package", [
            ("Select the sender’s card.", "Use a fingerprint you confirmed independently."),
            ("Verify first.", "A public card is all you need to check the signature."),
            ("Decrypt locally.", "Unlock the recipient key first if you want to recover the file. Only open files you trust."),
        ])


def research():
    title("Performance benchmarks", "Compare X25519 and ECDSA P-256 with ML-KEM-768 and ML-DSA-65.")
    with st.container(key="results"):
        a, b = st.columns([2, 1], vertical_alignment="bottom")
        trials = a.select_slider("Trials per measurement", (3, 5, 10, 20), value=5)
        if b.button("Run benchmark", type="primary", icon=":material/play_arrow:", width="stretch"):
            bar = st.progress(0, text="Measuring full file round trips…")
            state.report = benchmark.run(trials, progress=bar.progress)
            state.trials = trials
            bar.empty()
        st.caption("Synthetic files · 1 KiB, 64 KiB, 1 MiB and 8 MiB · AES-256-GCM in both suites")
        if "report" in state:
            st.subheader("Full round trip")
            st.caption(f"Median of {state.trials} timed trials after one warm-up. Peak RSS includes the Python worker.")
            st.pyplot(benchmark.chart(state.report["files"]))
            for label, name in (("files", "File processing"), ("operations", "Operation timings"),
                                ("keys", "Encoded key sizes")):
                st.markdown(f"**{name}**")
                if label == "keys":
                    st.caption("DER public (SPKI) and private (PKCS #8) bytes. PQ private keys use compact seeds.")
                st.dataframe(state.report[label].round(4), hide_index=True, width="stretch")
                st.download_button(f"Save {name.lower()} CSV", state.report[label].to_csv(index=False),
                                   f"{label}.csv", "text/csv", on_click="ignore")
        with st.expander("How measurements work"):
            st.write("Key establishment covers both parties, including ephemeral X25519 generation. "
                     "Signing and verification use a 4 KiB message. File timings include packaging, "
                     "verification, decryption and a byte comparison. Identity creation and disk I/O are excluded. "
                     "Each file size and suite runs in a fresh process. Results depend on local system load.")


status = "Local session" if "identity" not in state else "Unlocked · " + state.identity.public.fingerprint.hex()[:10]
st.html(f"""<div class="k-head"><div class="k-brand">
{illustration("logo.svg", "k-logo")}Keyfold<span class="k-tag">Post-quantum file sharing</span></div>
<div class="k-status">{status}</div></div>""")
pages = st.tabs(["Your keys", "Send", "Receive", "Benchmarks"], on_change=clear_output, key="page")
for tab, render in zip(pages, (keys, send, receive, research)):
    if tab.open:
        with tab:
            try:
                render()
            except FileError as error:
                st.error(str(error))
st.html(f'<div class="k-foot"><span>ML-KEM-768 · AES-256-GCM · ML-DSA-65</span><span>{version}</span></div>')
