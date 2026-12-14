"""Tests for the per-run verify log (no Rar.exe needed)."""

import io
import sys
from types import SimpleNamespace

from backuper.runlog import LOG_SUFFIX, RunLog, open_run_log, tee

TS = "2026-01-02_030405"


def _fake_result(exit_code=0, description="All OK", out="out text", err="err text"):
    return SimpleNamespace(
        exit_code=exit_code,
        exit_description=description,
        stdout=lambda: out,
        stderr=lambda: err,
    )


def _read(runlog: RunLog) -> str:
    return runlog.path.read_text(encoding="utf-8")


def test_open_run_log_creates_file_with_header(tmp_path):
    runlog = open_run_log(tmp_path, tmp_path, "== header ==\n", ts=TS)
    assert runlog is not None
    try:
        assert runlog.path.parent == tmp_path
        assert runlog.path.name == f"{TS}{LOG_SUFFIX}"
        assert runlog.path.is_file()
        assert _read(runlog) == "== header ==\n"
    finally:
        runlog.close()


def test_open_run_log_bumps_timestamp_on_collision(tmp_path):
    first = open_run_log(tmp_path, tmp_path, "one\n", ts=TS)
    second = open_run_log(tmp_path, tmp_path, "two\n", ts=TS)
    assert first is not None and second is not None
    try:
        assert first.path != second.path
        assert first.path.name == f"{TS}{LOG_SUFFIX}"
        assert second.path.name == f"2026-01-02_030406{LOG_SUFFIX}"
        assert first.path.is_file() and second.path.is_file()
        assert _read(first) == "one\n"
        assert _read(second) == "two\n"
    finally:
        first.close()
        second.close()


def test_open_run_log_falls_back_to_job_dir(tmp_path):
    notadir = tmp_path / "notadir"
    notadir.write_text("i am a file", encoding="utf-8")
    epoch_dir = notadir / "epoch"
    job_dir = tmp_path / "job"
    job_dir.mkdir()
    runlog = open_run_log(epoch_dir, job_dir, "header\n", ts=TS)
    assert runlog is not None
    try:
        assert runlog.path.parent == job_dir
        assert runlog.path.is_file()
        assert _read(runlog) == "header\n"
    finally:
        runlog.close()


def test_open_run_log_returns_none_when_nothing_works(tmp_path, capsys):
    notadir = tmp_path / "notadir"
    notadir.write_text("i am a file", encoding="utf-8")
    runlog = open_run_log(notadir / "a", notadir / "b", "header\n", ts=TS)
    assert runlog is None
    assert "warning" in capsys.readouterr().err.lower()


def test_write_after_close_is_noop_and_close_is_idempotent(tmp_path):
    runlog = open_run_log(tmp_path, tmp_path, "header\n", ts=TS)
    assert runlog is not None
    runlog.write("before\n")
    runlog.close()
    runlog.write("after\n")
    runlog.close()
    text = _read(runlog)
    assert "before" in text
    assert "after" not in text


def test_raw_rar_writes_all_sections(tmp_path):
    runlog = open_run_log(tmp_path, tmp_path, "", ts=TS)
    assert runlog is not None
    try:
        runlog.raw_rar("create", _fake_result(exit_code=0, description="All OK"))
        text = _read(runlog)
        assert "=== create ===" in text
        assert "exit code: 0 (All OK)" in text
        assert "--- stdout ---" in text
        assert "out text" in text
        assert "--- stderr ---" in text
        assert "err text" in text
        assert text.endswith("\n")
    finally:
        runlog.close()


def test_raw_rar_survives_broken_result(tmp_path):
    def boom():
        raise RuntimeError("no output")

    broken = SimpleNamespace(exit_code=1, exit_description="bad", stdout=boom, stderr=lambda: "")
    runlog = open_run_log(tmp_path, tmp_path, "", ts=TS)
    assert runlog is not None
    try:
        runlog.raw_rar("test", broken)  # must not raise
        text = _read(runlog)
        assert "=== test ===" in text
        assert "exit code: 1 (bad)" in text
        assert "<unavailable>" in text
    finally:
        runlog.close()


def test_finish_writes_exit_code_and_duration(tmp_path):
    runlog = open_run_log(tmp_path, tmp_path, "", ts=TS)
    assert runlog is not None
    try:
        runlog.finish(exit_code=3, elapsed_s=62)
        runlog.finish(exit_code=9, elapsed_s=1)  # idempotent
        text = _read(runlog)
        assert "finished: exit code 3 after 1m 02s" in text
        assert "exit code 9" not in text
    finally:
        runlog.close()


def test_finish_with_none_exit_code_says_unknown(tmp_path):
    runlog = open_run_log(tmp_path, tmp_path, "", ts=TS)
    assert runlog is not None
    try:
        runlog.finish(exit_code=None, elapsed_s=0.5)
        assert "finished: exit code unknown after 0.5s" in _read(runlog)
    finally:
        runlog.close()


def test_tee_mirrors_permanent_lines_only(tmp_path):
    runlog = open_run_log(tmp_path, tmp_path, "header\n", ts=TS)
    assert runlog is not None
    real_out, real_err = io.StringIO(), io.StringIO()
    saved = sys.stdout, sys.stderr
    sys.stdout, sys.stderr = real_out, real_err
    try:
        with tee(runlog):
            print("normal text")
            sys.stdout.write("\rrepaint chunk")
            print("summary: 3 files")
            print("err line", file=sys.stderr)
        assert sys.stdout is real_out
        assert sys.stderr is real_err
    finally:
        sys.stdout, sys.stderr = saved
        runlog.close()

    text = _read(runlog)
    assert "normal text" in text
    assert "summary: 3 files" in text
    assert "err line" in text
    assert "\rrepaint chunk" not in text
    # The real streams still got everything, including the live repaint.
    assert "normal text" in real_out.getvalue()
    assert "\rrepaint chunk" in real_out.getvalue()
    assert "err line" in real_err.getvalue()


def test_tee_none_is_noop():
    out, err = sys.stdout, sys.stderr
    with tee(None):
        print("visible")
    assert sys.stdout is out
    assert sys.stderr is err


def test_tee_restores_streams_on_exception(tmp_path):
    runlog = open_run_log(tmp_path, tmp_path, "", ts=TS)
    assert runlog is not None
    real_out = io.StringIO()
    saved = sys.stdout, sys.stderr
    sys.stdout, sys.stderr = real_out, io.StringIO()
    try:
        try:
            with tee(runlog):
                raise RuntimeError("boom")
        except RuntimeError:
            pass
        assert sys.stdout is real_out
    finally:
        sys.stdout, sys.stderr = saved
        runlog.close()
