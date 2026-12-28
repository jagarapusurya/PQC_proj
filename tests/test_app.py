from streamlit.testing.v1 import AppTest

from keyfold.keys import Identity


def test_dashboard_round_trip():
    app = AppTest.from_file("../app.py", default_timeout=60).run()
    assert not app.exception
    password = "local test passphrase only"
    for entry in app.text_input:
        entry.input(password)
    app.button[0].click().run()
    assert len(app.download_button) == 2
    alice = app.session_state["identity"].public
    bob = Identity.generate()
    app.session_state["page"] = "Send"
    app.run()
    app.file_uploader[0].upload("notes.txt", b"example")
    app.file_uploader[1].upload("bob.pqpub", bob.public.export())
    app.run()
    app.checkbox[0].check().run()
    app.button[0].click().run()
    assert not app.exception
    package = app.session_state["sealed"]
    app.session_state["page"] = "Your keys"
    app.run()
    app.button[0].click().run()
    assert not app.download_button
    app.segmented_control[0].set_value("Unlock existing").run()
    app.file_uploader[0].upload("bob.pqkey", bob.lock(password)).run()
    app.text_input[0].input(password)
    app.button[0].click().run()
    assert app.session_state["identity"].public.fingerprint == bob.public.fingerprint
    app.session_state["page"] = "Receive"
    app.run()
    app.file_uploader[0].upload("transfer.pqs", package)
    app.file_uploader[1].upload("alice.pqpub", alice.export())
    app.run()
    app.checkbox[0].check().run()
    app.button[0].click().run()
    assert not app.download_button
    app.button[1].click().run()
    assert app.session_state["opened"] == ("notes.txt", b"example")
    assert len(app.download_button) == 1
    app.file_uploader[0].clear().run()
    assert not app.download_button
    assert not app.exception


def test_dashboard_benchmarks():
    app = AppTest.from_file("../app.py", default_timeout=120).run()
    app.session_state["page"] = "Benchmarks"
    app.run()
    app.button[0].click().run()
    assert not app.exception
    assert len(app.dataframe) == len(app.download_button) == 3
