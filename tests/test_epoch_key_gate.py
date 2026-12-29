"""Strict epoch/key consistency gate before a diff is appended.

An epoch may only be continued when the job's ``config.yaml`` confirms the
recipient key and encryption mode embedded in the epoch tip. Everything here
drives the real CLI against a real Rar.exe; the archive set is asserted to be
untouched by a refused diff.
"""

from __future__ import annotations

import conftest
import pytest

from backuper import chain, runner
from backuper.config import CONFIG_NAME, load_config

pytestmark = pytest.mark.skipif(conftest.RAR_PATH is None, reason="Rar.exe not found")


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------

def _encrypted_epoch(job) -> object:
    """keygen + full on the job fixture; returns the new epoch directory."""
    job.make_source(**{"a.txt": "one", "sub/b.txt": "two"})
    assert conftest.run_cli(["keygen", job.dir]) == 0
    assert conftest.run_cli(["full", job.dir]) == 0
    return job.latest_epoch()


def _change_source(job) -> None:
    (job.src / "a.txt").write_bytes(b"changed with a different size")


def _archive_names(epoch_dir) -> list[str]:
    return [p.name for p in chain.epoch_archives(epoch_dir)]


def _assert_no_new_archive(job, epoch_dir, before: list[str]) -> None:
    assert _archive_names(epoch_dir) == before
    assert list(epoch_dir.glob("*.rar.tmp")) == []


# ---------------------------------------------------------------------------
# the epoch keeps working while nothing changed
# ---------------------------------------------------------------------------

def test_same_key_diff_continues(job):
    epoch = _encrypted_epoch(job)
    _change_source(job)
    assert conftest.run_cli(["diff", job.dir]) == 0
    assert len(chain.epoch_archives(epoch)) == 2


# ---------------------------------------------------------------------------
# recipient key changed in the job config -> refuse (exit 5)
# ---------------------------------------------------------------------------

def test_regenerated_recipient_key_stops_diff_before_writing(job, capsys):
    epoch = _encrypted_epoch(job)
    _change_source(job)
    old_id = load_config(job.config_path()).recipient_key_id

    assert conftest.run_cli(["keygen", job.dir, "--force"]) == 0
    new_id = load_config(job.config_path()).recipient_key_id
    assert new_id and new_id != old_id

    before = _archive_names(epoch)
    assert conftest.run_cli(["diff", job.dir]) == 5
    err = capsys.readouterr().err
    assert "recipient key mismatch" in err
    assert old_id in err and new_id in err
    assert "restore the original public key or start a new full epoch" in err
    _assert_no_new_archive(job, epoch, before)

    # --dry-run is gated too: no scan summary, no archive
    assert conftest.run_cli(["diff", job.dir, "--dry-run"]) == 5
    err = capsys.readouterr().err
    assert "recipient key mismatch" in err
    assert "dry run" not in capsys.readouterr().out
    _assert_no_new_archive(job, epoch, before)


# ---------------------------------------------------------------------------
# config.yaml missing / unencrypted on an encrypted epoch -> refuse
# ---------------------------------------------------------------------------

def test_missing_job_config_on_encrypted_epoch_stops_diff(job, capsys):
    epoch = _encrypted_epoch(job)
    _change_source(job)
    (job.dir / CONFIG_NAME).unlink()
    before = _archive_names(epoch)

    assert conftest.run_cli(["diff", job.dir]) == 5
    err = capsys.readouterr().err
    assert CONFIG_NAME in err
    assert "missing or unreadable" in err
    _assert_no_new_archive(job, epoch, before)


def test_unencrypted_job_config_on_encrypted_epoch_stops_diff(job, capsys):
    epoch = _encrypted_epoch(job)
    _change_source(job)
    # a valid config without any key: the epoch's key can no longer be
    # confirmed, so appending a diff would be unsafe
    job.write_config(conftest.default_config_text(job.src))
    before = _archive_names(epoch)

    assert conftest.run_cli(["diff", job.dir]) == 5
    err = capsys.readouterr().err
    assert "enables no encryption" in err
    assert "no recipient public key" in err
    _assert_no_new_archive(job, epoch, before)


# ---------------------------------------------------------------------------
# encryption enabled on an unencrypted epoch -> refuse
# ---------------------------------------------------------------------------

def test_encrypted_job_config_on_unencrypted_epoch_stops_diff(job, capsys):
    job.make_source(**{"a.txt": "one"})
    assert conftest.run_cli(["full", job.dir]) == 0
    epoch = job.latest_epoch()
    assert job.manifest_of(job.tip()).encryption is None

    # same config, now with a recipient key -> encryption mismatch
    assert conftest.run_cli(["keygen", job.dir]) == 0
    _change_source(job)
    before = _archive_names(epoch)

    assert conftest.run_cli(["diff", job.dir]) == 5
    err = capsys.readouterr().err
    assert "unencrypted but the job config" in err
    assert "start a new full epoch" in err
    _assert_no_new_archive(job, epoch, before)


def test_unencrypted_epoch_without_job_config_continues(job, capsys):
    job.make_source(**{"a.txt": "one"})
    assert conftest.run_cli(["full", job.dir]) == 0
    epoch = job.latest_epoch()
    (job.dir / CONFIG_NAME).unlink()

    _change_source(job)
    assert conftest.run_cli(["diff", job.dir]) == 0
    assert len(chain.epoch_archives(epoch)) == 2
    assert "error:" not in capsys.readouterr().err


# ---------------------------------------------------------------------------
# a replaced key can start a fresh full epoch; its diffs then continue
# ---------------------------------------------------------------------------

def test_new_full_epoch_after_key_change(job, monkeypatch, capsys):
    first = _encrypted_epoch(job)
    _change_source(job)

    # rotate the recipient key: the old epoch can no longer be extended
    assert conftest.run_cli(["keygen", job.dir, "--force"]) == 0
    assert conftest.run_cli(["diff", job.dir]) == 5
    capsys.readouterr()

    # a new full epoch is allowed (a later timestamp -> its own epoch dir)
    monkeypatch.setattr(runner, "_local_ts", lambda: "2030-01-02_030000")
    _change_source(job)
    assert conftest.run_cli(["full", job.dir]) == 0
    epochs = job.epoch_dirs()
    assert first in epochs and len(epochs) == 2
    second = job.latest_epoch()
    assert second != first

    # and the new epoch accepts diffs normally
    (job.src / "a.txt").write_bytes(b"another change")
    assert conftest.run_cli(["diff", job.dir]) == 0
    assert len(chain.epoch_archives(second)) == 2
    assert conftest.run_cli(["verify", job.dir, "--archiver-test", "yes"]) == 0
