import sys

import pytest

from beaconwarden import __version__, cli


def run(monkeypatch: pytest.MonkeyPatch, *args: str) -> int | str | None:
    monkeypatch.setattr(sys, "argv", ["bwarden", *args])
    with pytest.raises(SystemExit) as exit_info:
        cli.main()
    return exit_info.value.code


def test_version(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    assert run(monkeypatch, "version") == 0
    output = capsys.readouterr().out
    assert __version__ in output and "Kevin Alfredo" in output


def test_expected_error_is_clear(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    assert run(monkeypatch) == 1
    error = capsys.readouterr().err
    assert error.count("terminal interactiva") == 1 and "Traceback" not in error
