"""Focused tests for isolated test database setup and MongoDB availability checks."""

import sys
from pathlib import Path
from unittest.mock import MagicMock, patch

import pymongo.errors
import pytest

TESTS_DIR = Path(__file__).resolve().parent
if str(TESTS_DIR) not in sys.path:
    sys.path.insert(0, str(TESTS_DIR))

import conftest


def test_test_database_is_isolated_from_production():
    """Verify pytest configures settings to target insider_threat_test exclusively."""
    from app.core.config import settings

    assert conftest.TEST_DB_NAME == "insider_threat_test"
    assert settings.MONGODB_DATABASE == "insider_threat_test"
    assert settings.DATABASE_NAME == "insider_threat_test"


def test_seed_test_database_fails_fast_when_mongodb_unavailable():
    """Verify _seed_test_database raises an actionable RuntimeError when MongoDB cannot be reached."""
    mock_client = MagicMock()
    mock_client.admin.command.side_effect = pymongo.errors.ServerSelectionTimeoutError(
        "localhost:27017: Connection refused"
    )

    with patch.object(conftest.pymongo, "MongoClient", return_value=mock_client):
        with pytest.raises(RuntimeError) as exc_info:
            conftest._seed_test_database()

    msg = str(exc_info.value)
    assert "MongoDB must be running" in msg
    assert "insider_threat_test" in msg
    assert "brew services start mongodb-community" in msg
    mock_client.close.assert_called_once()


def test_isolated_test_database_fixture_propagates_setup_failure():
    """Verify isolated_test_database fixture does not swallow MongoDB connection failures."""
    with patch.object(
        conftest,
        "_seed_test_database",
        side_effect=RuntimeError("Test database setup failed: MongoDB must be running"),
    ), patch.object(conftest, "_drop_test_database") as mock_drop:
        gen = conftest.isolated_test_database.__wrapped__()
        with pytest.raises(RuntimeError, match="MongoDB must be running"):
            next(gen)
        mock_drop.assert_not_called()
