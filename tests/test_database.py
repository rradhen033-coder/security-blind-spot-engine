    
import sqlite3
import unittest


class TestDatabase(unittest.TestCase):

    def setUp(self):
        self.connection = sqlite3.connect("security.db")
        self.cursor = self.connection.cursor()

    def tearDown(self):
        self.connection.close()

    def test_assets_table_exists(self):
        self.cursor.execute("""
            SELECT name FROM sqlite_master
            WHERE type='table' AND name='assets'
        """)
        self.assertIsNotNone(self.cursor.fetchone())

    def test_security_logs_table_exists(self):
        self.cursor.execute("""
            SELECT name FROM sqlite_master
            WHERE type='table' AND name='security_logs'
        """)
        self.assertIsNotNone(self.cursor.fetchone())

    def test_heartbeats_table_exists(self):
        self.cursor.execute("""
            SELECT name FROM sqlite_master
            WHERE type='table' AND name='heartbeats'
        """)
        self.assertIsNotNone(self.cursor.fetchone())

    def test_assets_columns(self):
        self.cursor.execute("PRAGMA table_info(assets)")
        columns = [row[1] for row in self.cursor.fetchall()]

        self.assertIn("asset_id", columns)
        self.assertIn("device_name", columns)
        self.assertIn("operating_system", columns)
        self.assertIn("ip_address", columns)

    def test_security_logs_columns(self):
        self.cursor.execute("PRAGMA table_info(security_logs)")
        columns = [row[1] for row in self.cursor.fetchall()]

        self.assertIn("timestamp", columns)
        self.assertIn("ip_address", columns)
        self.assertIn("event_type", columns)

    def test_heartbeats_columns(self):
        self.cursor.execute("PRAGMA table_info(heartbeats)")
        columns = [row[1] for row in self.cursor.fetchall()]

        self.assertIn("timestamp", columns)
        self.assertIn("ip_address", columns)
        self.assertIn("agent_status", columns)

    def test_assets_count(self):
        self.cursor.execute("SELECT COUNT(*) FROM assets")
        count = self.cursor.fetchone()[0]

        self.assertEqual(count, 6)

    def test_valid_login_events(self):
        self.cursor.execute("""
            SELECT COUNT(*) FROM security_logs
            WHERE event_type NOT IN ('LOGIN_SUCCESS', 'LOGIN_FAILED')
        """)
        invalid_count = self.cursor.fetchone()[0]

        self.assertEqual(invalid_count, 0)


if __name__ == "__main__":
    unittest.main()

