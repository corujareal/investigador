"""Regression tests for private and atomic settings persistence."""
import os
import stat

import pytest

from app import config


@pytest.fixture
def isolated_settings(tmp_path, monkeypatch):
    data = tmp_path / "data"
    monkeypatch.setattr(config, "DATA_DIR", data)
    monkeypatch.setattr(config, "LOG_DIR", data / "logs")
    monkeypatch.setattr(config, "SETTINGS_PATH", data / "settings.json")
    return data


def test_settings_round_trip(isolated_settings):
    config.save_settings({"theme": "red", "serper_api_key": "test-only"})
    settings = config.load_settings()
    assert settings["theme"] == "red"
    assert settings["serper_api_key"] == "test-only"


@pytest.mark.skipif(os.name != "posix", reason="POSIX mode bits only")
def test_new_settings_permissions(isolated_settings):
    config.save_settings({"theme": "red"})
    assert stat.S_IMODE(config.SETTINGS_PATH.stat().st_mode) & 0o077 == 0
    assert stat.S_IMODE(isolated_settings.stat().st_mode) & 0o077 == 0


def test_failed_serialization_preserves_previous_settings(isolated_settings):
    config.save_settings({"theme": "red"})
    previous = config.SETTINGS_PATH.read_bytes()
    with pytest.raises(TypeError):
        config.save_settings({"invalid": object()})
    assert config.SETTINGS_PATH.read_bytes() == previous
    assert not list(isolated_settings.glob(".settings-*"))


def test_successful_replacement_leaves_no_temp_files(isolated_settings):
    config.save_settings({"theme": "red"})
    config.save_settings({"theme": "purple"})
    assert config.load_settings()["theme"] == "purple"
    assert not list(isolated_settings.glob(".settings-*"))
