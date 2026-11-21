import os
import tempfile
import shutil
from pathlib import Path

import pytest

_TEST_DATABASE_DIRECTORY = tempfile.mkdtemp(prefix="zexxraven_tests_")
_TEST_DATABASE_PATH = Path(_TEST_DATABASE_DIRECTORY) / "test.db"
_ORIGINAL_DATABASE_PATH = os.environ.get("ZEXXRAVEN_DB_PATH")

os.environ["ZEXXRAVEN_DB_PATH"] = str(_TEST_DATABASE_PATH)


@pytest.fixture(scope="session", autouse=True)
def initialize_test_database():
    from database.db import initialize_database

    initialize_database()
    yield


def pytest_unconfigure():
    if _ORIGINAL_DATABASE_PATH is None:
        os.environ.pop("ZEXXRAVEN_DB_PATH", None)
    else:
        os.environ["ZEXXRAVEN_DB_PATH"] = _ORIGINAL_DATABASE_PATH

    shutil.rmtree(_TEST_DATABASE_DIRECTORY, ignore_errors=True)