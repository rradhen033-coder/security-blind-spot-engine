
import sqlite3
from datetime import datetime

connection = sqlite3.connect("security.db")
cursor = connection.cursor()

# Get all assets
cursor.execute("SELECT asset_id, device_name, ip_address FROM assets")
assets = cursor.fetchall()

# Check every asset
for asset in assets:

    asset_id = asset[0]
    device_name = asset[1]
    ip_address = asset[2]

    risk_score = 0
    risk_reasons = []

    # Check whether security logs exist
    cursor.execute(
        "SELECT COUNT(*) FROM security_logs WHERE ip_address = ?",
        (ip_address,)
    )

    log_count = cursor.fetchone()[0]

    if log_count == 0:
        risk_score += 40
        risk_reasons.append("Missing security logs")

    # Get the latest heartbeat
    cursor.execute("""
        SELECT timestamp, agent_status
        FROM heartbeats
        WHERE ip_address = ?
        ORDER BY timestamp DESC, heartbeat_id DESC
        LIMIT 1
    """, (ip_address,))

    agent_result = cursor.fetchone()

    if agent_result is None:
        risk_score += 30
        risk_reasons.append("No heartbeat received")

    else:
        last_heartbeat = datetime.strptime(
            agent_result[0], "%Y-%m-%d %H:%M:%S"
        )

        agent_status = agent_result[1]

        current_time = datetime.now()
        time_difference = current_time - last_heartbeat
        delay_minutes = time_difference.total_seconds() / 60

        if delay_minutes > 5:
            risk_score += 20
            risk_reasons.append("Delayed heartbeat")

        if agent_status == "ERROR":
            risk_score += 30
            risk_reasons.append("Unhealthy monitoring agent")

    # Calculate severity
    if risk_score <= 20:
        severity = "LOW"
    elif risk_score <= 49:
        severity = "MEDIUM"
    else:
        severity = "HIGH"

    # Display device risk report
    print("\nDEVICE RISK REPORT")
    print("------------------")
    print("Asset ID:", asset_id)
    print("Device Name:", device_name)
    print("IP Address:", ip_address)
    print("Risk Score:", risk_score)
    print("Risk Severity:", severity)
    print("Risk Reasons:")

    if risk_reasons:
        for reason in risk_reasons:
            print("-", reason)
    else:
        print("- No risk issues detected")

connection.close()
