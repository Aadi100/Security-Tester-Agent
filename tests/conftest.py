"""pytest setup for the web app tests, which keep their data in MongoDB.

* Without a reachable MongoDB (SECAGENT_MONGO_URI, default 127.0.0.1:27017) the tests that start the web app or its
  store are skipped instead of failing.
* Every test database the run creates (secagent_*) is dropped at the end; databases that were there before are left
  alone.
"""
from __future__ import annotations

import inspect
import os

import pytest

URI = os.environ.get("SECAGENT_MONGO_URI", "mongodb://127.0.0.1:27017")
NEEDS_MONGO = ("create_app(", "Store(", "self.store", "self.app")


def _client():
    try:
        from pymongo import MongoClient
        c = MongoClient(URI, serverSelectionTimeoutMS=1500)
        c.admin.command("ping")
        return c
    except Exception:  # noqa: BLE001 - pymongo missing or no server
        return None


def _uses_mongo(item) -> bool:
    parts = [getattr(item, "function", None), getattr(getattr(item, "cls", None), "setUp", None),
             getattr(getattr(item, "cls", None), "setUpClass", None)]
    for p in parts:
        try:
            if p is not None and any(x in inspect.getsource(p) for x in NEEDS_MONGO):
                return True
        except (OSError, TypeError):
            pass
    return False


def pytest_collection_modifyitems(config, items):
    if _client() is not None:
        return
    skip = pytest.mark.skip(reason=f"needs MongoDB at {URI} (the web app stores its data there)")
    for item in items:
        if _uses_mongo(item):
            item.add_marker(skip)


@pytest.fixture(scope="session", autouse=True)
def _drop_test_databases():
    c = _client()
    before = set(c.list_database_names()) if c else set()
    yield
    if c is None:
        return
    for name in set(c.list_database_names()) - before:
        if name.startswith("secagent_"):
            c.drop_database(name)
