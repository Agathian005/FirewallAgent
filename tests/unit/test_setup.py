"""The script that makes the first start easy must never replace working passwords."""

import runpy

import pytest

from tests.conftest import REPO_ROOT


@pytest.fixture
def setup(tmp_path, monkeypatch):
    script = runpy.run_path(str(REPO_ROOT / "scripts" / "setup.py"))
    example = (REPO_ROOT / ".env.example").read_text(encoding="utf-8")
    (tmp_path / ".env.example").write_text(example, encoding="utf-8")

    def run(database=False):
        monkeypatch.setitem(script["main"].__globals__, "database_exists", lambda: database)
        script["main"](tmp_path)
        return (tmp_path / ".env").read_text(encoding="utf-8")

    return run


def test_every_password_is_random_and_different(setup):
    lines = [line for line in setup().splitlines() if not line.startswith("#")]
    values = [line.split("=", 1)[1] for line in lines]
    assert len(values) == len(set(values)) == 3
    assert all(len(value) >= 32 and "change-me" not in value for value in values)


def test_a_second_run_keeps_the_passwords(setup):
    assert setup() == setup()


def test_it_stops_if_an_older_database_needs_the_old_passwords(setup, tmp_path):
    with pytest.raises(SystemExit, match="old passwords"):
        setup(database=True)
    assert not (tmp_path / ".env").exists()
