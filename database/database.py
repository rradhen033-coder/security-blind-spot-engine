
import sqlite3
import csv
from datetime import datetime



def create_database():
    connection = sqlite3.connect("security.db")
    cursor = connection.cursor()

    # Assets table
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS assets (
            asset_id TEXT PRIMARY KEY,
            device_name TEXT NOT NULL,
            operating_system TEXT NOT NULL,
            ip_address TEXT
        )
    """)

    # Security logs table
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS security_logs (
            log_id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            ip_address TEXT NOT NULL,
            event_type TEXT NOT NULL
        )
    """)

    # Heartbeats table
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS heartbeats (
            heartbeat_id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            ip_address TEXT NOT NULL,
            agent_status TEXT NOT NULL DEFAULT 'UNKNOWN'
        )
    """)

    connection.commit()
    connection.close()

    print("Database and tables created successfully!")


# 2. CREATE: ADD ONE ASSET
def create_asset(asset_id, device_name, operating_system, ip_address):

    connection = sqlite3.connect("security.db")
    cursor = connection.cursor()

    cursor.execute("""
        INSERT OR IGNORE INTO assets
        (asset_id, device_name, operating_system, ip_address)
        VALUES (?, ?, ?, ?)
    """, (asset_id, device_name, operating_system, ip_address))

    connection.commit()
    connection.close()

    print("Asset added successfully!")


# 3. READ: DISPLAY ALL ASSETS
def display_assets():

    connection = sqlite3.connect("security.db")
    cursor = connection.cursor()

    cursor.execute("SELECT * FROM assets")

    records = cursor.fetchall()

    for record in records:
        print(record)

    connection.close()


# 4. UPDATE: MODIFY AN ASSET
def update_asset(asset_id, new_operating_system):

    connection = sqlite3.connect("security.db")
    cursor = connection.cursor()

    cursor.execute("""
        UPDATE assets
        SET operating_system = ?
        WHERE asset_id = ?
    """, (new_operating_system, asset_id))

    connection.commit()
    connection.close()

    print("Asset updated successfully!")


# 5. DELETE: REMOVE AN ASSET
def delete_asset(asset_id):

    connection = sqlite3.connect("security.db")
    cursor = connection.cursor()

    cursor.execute("""
        DELETE FROM assets
        WHERE asset_id = ?
    """, (asset_id,))

    connection.commit()
    connection.close()

    print("Asset deleted successfully!")


# 6. IMPORT ASSETS FROM CSV
def import_assets_from_csv():

    assets = []

    with open("data/assets.csv", "r") as file:

        reader = csv.DictReader(file)

        for asset in reader:

            assets.append((
                asset["asset_id"],
                asset["device_name"],
                asset["operating_system"],
                asset["ip_address"]
            ))

    connection = sqlite3.connect("security.db")
    cursor = connection.cursor()

    cursor.executemany("""
        INSERT OR IGNORE INTO assets
        (asset_id, device_name, operating_system, ip_address)
        VALUES (?, ?, ?, ?)
    """, assets)

    connection.commit()
    connection.close()

    print("CSV asset import completed!")


# 7. INSERT SECURITY LOG

def insert_security_log(timestamp, ip_address, event_type):

    connection = sqlite3.connect("security.db")
    cursor = connection.cursor()

    # Check whether this log already exists
    cursor.execute("""
        SELECT 1 FROM security_logs
        WHERE timestamp = ?
        AND ip_address = ?
        AND event_type = ?
    """, (timestamp, ip_address, event_type))

    existing_log = cursor.fetchone()

    if existing_log:
        print("Duplicate log skipped!")
    else:
        cursor.execute("""
            INSERT INTO security_logs
            (timestamp, ip_address, event_type)
            VALUES (?, ?, ?)
        """, (timestamp, ip_address, event_type))

        connection.commit()
        print("Security log inserted successfully!")

    connection.close()

def insert_heartbeat(timestamp, ip_address, agent_status):

    connection = sqlite3.connect("security.db")
    cursor = connection.cursor()

    cursor.execute("""
        INSERT INTO heartbeats (timestamp, ip_address, agent_status)
        VALUES (?, ?, ?)
    """, (timestamp, ip_address, agent_status))

    connection.commit()
    connection.close()

    print("Heartbeat inserted successfully!")
    
def display_heartbeats():

    connection = sqlite3.connect("security.db")
    cursor = connection.cursor()

    cursor.execute("SELECT * FROM heartbeats")

    records = cursor.fetchall()

    for record in records:
        print(record)

    connection.close()


# 7. DETECT DELAYED HEARTBEATS

def detect_delayed_heartbeats():

    connection = sqlite3.connect("security.db")
    cursor = connection.cursor()

    cursor.execute("SELECT ip_address FROM assets")
    assets = cursor.fetchall()

    print("\nHEARTBEAT MONITORING REPORT")
    print("--------------------------")

    for asset in assets:

        ip_address = asset[0]

        cursor.execute("""
            SELECT MAX(timestamp)
            FROM heartbeats
            WHERE ip_address = ?
        """, (ip_address,))

        result = cursor.fetchone()
        last_heartbeat = result[0]

        if last_heartbeat is None:

            print(ip_address, "- NO HEARTBEAT RECEIVED")

        else:

            last_heartbeat_time = datetime.strptime(
                last_heartbeat, "%Y-%m-%d %H:%M:%S"
            )

            current_time = datetime.now()

            time_difference = current_time - last_heartbeat_time

            delay_minutes = time_difference.total_seconds() / 60

            if delay_minutes > 5:
                print(ip_address, "- WARNING: DELAYED HEARTBEAT")
            else:
                print(ip_address, "- HEARTBEAT HEALTHY")

    connection.close()


# 8. DETECT UNHEALTHY AGENTS

def detect_unhealthy_agents():

    connection = sqlite3.connect("security.db")
    cursor = connection.cursor()

    cursor.execute("SELECT ip_address FROM assets")
    assets = cursor.fetchall()

    print("\nUNHEALTHY AGENT REPORT")
    print("----------------------")

    for asset in assets:

        ip_address = asset[0]

        cursor.execute("""
            SELECT agent_status
            FROM heartbeats
            WHERE ip_address = ?
            ORDER BY timestamp DESC, heartbeat_id DESC
            LIMIT 1
        """, (ip_address,))

        result = cursor.fetchone()

        if result is None:
            print(ip_address, "- NO AGENT STATUS")

        elif result[0] == "ERROR":
            print(ip_address, "- ALERT: UNHEALTHY AGENT")

        elif result[0] == "HEALTHY":
            print(ip_address, "- AGENT HEALTHY")

        else:
            print(ip_address, "- AGENT STATUS UNKNOWN")

    connection.close()

# 8. DISPLAY ALL SECURITY LOGS
def display_security_logs():

    connection = sqlite3.connect("security.db")
    cursor = connection.cursor()

    cursor.execute("SELECT * FROM security_logs")

    records = cursor.fetchall()

    for record in records:
        print(record)

    connection.close()


def detect_missing_logs():

    connection = sqlite3.connect("security.db")
    cursor = connection.cursor()

    cursor.execute("SELECT ip_address FROM assets")
    assets = cursor.fetchall()

    cursor.execute("SELECT DISTINCT ip_address FROM security_logs")
    logged_ips = cursor.fetchall()

    print("\nSECURITY MONITORING REPORT")
    print("--------------------------")

    for asset in assets:

        ip_address = asset[0]

        if (ip_address,) in logged_ips:
            print(ip_address, " - LOGS RECEIVED")

        else:
            print(ip_address, " - MISSING LOGS")

    connection.close()

# 9. MAIN PROGRAM
if __name__ == "__main__":

    create_database()

    print("\nImporting assets from CSV file:")

    import_assets_from_csv()

    print("\nDisplaying all assets:")


    display_assets()

