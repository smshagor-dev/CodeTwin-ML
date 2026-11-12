"""Shared in-memory synthetic database; survives code reloads of the other modules."""
import os
import sqlite3
import threading

HERE = os.path.dirname(os.path.abspath(__file__))
lock = threading.RLock()
_connection = sqlite3.connect(":memory:", check_same_thread=False, isolation_level=None)
with open(os.path.join(HERE, "schema.sql"), encoding="utf-8") as schema:
    _connection.executescript(schema.read())


def connection():
    return _connection
