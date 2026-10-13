import pytest

from arsenal_mcp.config import Config, bounded_wait


@pytest.mark.parametrize("seconds,expected", [(0, 0), (0.25, 0.25), (60, 60), (9999, 110)])
def test_wait_is_bounded(seconds, expected):
    assert bounded_wait(seconds) == expected


@pytest.mark.parametrize("seconds", [-1, float("nan"), float("inf"), -float("inf")])
def test_invalid_wait_is_rejected(seconds):
    with pytest.raises(ValueError, match="finite, non-negative"):
        bounded_wait(seconds)


def test_env_wait_is_capped(monkeypatch):
    monkeypatch.setenv("ARSENAL_WAIT", "9999")
    assert Config.from_env().wait == 110


@pytest.mark.parametrize("value", ["nan", "inf", "-1", "invalid"])
def test_invalid_env_wait_has_a_clear_error(monkeypatch, value):
    monkeypatch.setenv("ARSENAL_WAIT", value)
    with pytest.raises(SystemExit, match="ARSENAL_WAIT"):
        Config.from_env()
