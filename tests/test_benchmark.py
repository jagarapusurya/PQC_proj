from keyfold.benchmark import chart, run


def test_both_suites():
    report = run(trials=2, sizes=(1024, 64 * 1024))
    assert len(report["operations"]) == 10
    assert len(report["keys"]) == 4
    assert len(report["files"]) == 4
    assert (report["files"]["Peak RSS (MiB)"] > 0).all()
    assert (report["files"]["Median (ms)"] > 0).all()
    assert len(chart(report["files"]).axes) == 2
