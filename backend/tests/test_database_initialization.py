import os
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

from backend import database


class DatabaseInitializationTests(unittest.TestCase):
    def test_schema_failure_closes_connection_and_releases_database_file(self):
        with tempfile.TemporaryDirectory(prefix="securechat-initialization-") as folder:
            path = os.path.join(folder, "invalid.db")
            connection = database.get_connection(path)
            # An invalid schema should still raise its original error and release
            # its handle while that error's traceback remains alive.
            connection.execute("CREATE TABLE messages (message_id INTEGER PRIMARY KEY)")
            connection.commit()
            try:
                failure = None
                try:
                    with patch.object(database, "get_connection", return_value=connection):
                        database.initialize_database(path)
                except sqlite3.OperationalError as error:
                    failure = error
                self.assertIsNotNone(failure)
                self.assertIsNotNone(failure.__traceback__)
                self.assertIn("chat_id", str(failure))
                with self.assertRaises(sqlite3.ProgrammingError):
                    connection.execute("SELECT 1")
                os.replace(path, os.path.join(folder, "released.db"))
            finally:
                connection.close()


if __name__ == "__main__":
    unittest.main()
