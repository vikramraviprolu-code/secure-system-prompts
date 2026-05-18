import pytest
from unittest.mock import MagicMock


@pytest.fixture
def mock_anthropic(monkeypatch):
    """Mocks anthropic.Anthropic so each call returns a configurable mock."""
    mock_client = MagicMock()
    monkeypatch.setattr("anthropic.Anthropic", lambda *a, **kw: mock_client)
    return mock_client


def make_resp(text):
    m = MagicMock()
    m.content = [MagicMock(text=text)]
    return m
