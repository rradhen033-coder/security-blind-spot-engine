
import sqlite3
import unittest
import tempfile
import os
from unittest.mock import patch
from contextlib import redirect_stdout
from io import StringIO

from database import database


# Preserve the original SQLite connection
ORIGINAL_CONNECT = sqlite3.connect


class TestDetectionFunctions(unittest.TestCase):

    def setUp(self):
        # Create a temporary database
        self.temp_db = tempfile.NamedTemporaryFile(delete=False)
        self.temp_db.close()

        self.db_path = self.temp_db.name

        connection = ORIGINAL_CONNECT(self.db_path)
        cursor = connection.cursor()

        # Create assets table
        cursor.execute("""
            CREATE TABLE assets (
                asset_id TEXT PRIMARY KEY,
                device_name TEXT,
                operating_system TEXT,
                ip_address TEXT
            )
        """)

        # Create security logs table
        cursor.execute("""
            CREATE TABLE security_logs (
                log_id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT,
                ip_address TEXT,
                event_type TEXT
            )
        """)

        # Create heartbeats table
        cursor.execute("""
            CREATE TABLE heartbeats (
                heartbeat_id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT,
                ip_address TEXT,
                agent_status TEXT
            )
        """)

        # Insert a sample asset
        cursor.execute("""
            INSERT INTO assets VALUES
            ('A001', 'Test-Laptop', 'macOS', '192.168.1.10')
        """)

        connection.commit()
        connection.close()

        # Redirect database functions to the temporary database
        self.patcher = patch(
            "database.database.sqlite3.connect",
            side_effect=lambda *args, **kwargs: ORIGINAL_CONNECT(self.db_path)
        )

        self.patcher.start()

    def tearDown(self):
        self.patcher.stop()
        os.unlink(self.db_path)

    # Capture printed output
    def capture_output(self, function):
        output = StringIO()

        with redirect_stdout(output):
            function()

        return output.getvalue()

    # Test missing logs
    def test_missing_logs_detected(self):
        output = self.capture_output(
            database.detect_missing_logs
        )

        self.assertIn("MISSING LOGS", output)

    # Test logs received
    def test_logs_received_detected(self):
        connection = ORIGINAL_CONNECT(self.db_path)

        connection.execute("""
            INSERT INTO security_logs
            (timestamp, ip_address, event_type)
            VALUES (?, ?, ?)
        """, (
            "2026-12-07 10:00:00",
            "192.168.1.10",
            "LOGIN_SUCCESS"
        ))

        connection.commit()
        connection.close()

        output = self.capture_output(
            database.detect_missing_logs
        )

        self.assertIn("LOGS RECEIVED", output)

    # Test missing heartbeat
    def test_no_heartbeat_detected(self):
        output = self.capture_output(
            database.detect_delayed_heartbeats
        )

        self.assertIn("NO HEARTBEAT RECEIVED", output)

    # Test unhealthy agent
    def test_unhealthy_agent_detected(self):
        connection = ORIGINAL_CONNECT(self.db_path)

        connection.execute("""
            INSERT INTO heartbeats
            (timestamp, ip_address, agent_status)
            VALUES (?, ?, ?)
        """, (
            "2026-12-07 18:00:00",
            "192.168.1.10",
            "ERROR"
        ))

        connection.commit()
        connection.close()

        output = self.capture_output(
            database.detect_unhealthy_agents
        )

        self.assertIn("UNHEALTHY AGENT", output)


if __name__ == "__main__":
    unittest.main()
