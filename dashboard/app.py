import streamlit as st
import sqlite3
import pandas as pd
from datetime import datetime

st.set_page_config(
    page_title="Security Blind Spot Detection",
    page_icon="🛡️",
    layout="wide"
)

st.title("🛡️ Security Blind Spot Detection Engine")
st.subheader("Security Monitoring Dashboard")

if st.button("Refresh Dashboard"):
    st.rerun()

connection = sqlite3.connect("security.db")

assets = pd.read_sql_query(
    "SELECT * FROM assets",
    connection
)

heartbeats = pd.read_sql_query(
    "SELECT * FROM heartbeats",
    connection
)
security_logs = pd.read_sql_query(
    "SELECT * FROM security_logs",
    connection
)
# Security Event Type Analysis
st.subheader("Security Event Type Analysis")

# Login Event Summary
st.subheader("Login Event Summary")

failed_logins = len(
    security_logs[security_logs["event_type"] == "LOGIN_FAILED"]
)

successful_logins = len(
    security_logs[security_logs["event_type"] == "LOGIN_SUCCESS"]
)

col1, col2 = st.columns(2)

col1.metric("Failed Login Attempts", failed_logins)
col2.metric("Successful Logins", successful_logins)
# Failed Login Investigation
st.subheader("Failed Login Investigation")

failed_events = security_logs[
    security_logs["event_type"] == "LOGIN_FAILED"
]

st.write("Total Failed Login Events:", len(failed_events))

st.dataframe(
    failed_events[
        ["timestamp", "ip_address", "event_type"]
    ],
    width="stretch"
)
# Failed Login Activity by IP
st.subheader("Failed Login Activity by IP")

failed_ip_counts = (
    failed_events["ip_address"]
    .value_counts()
    .reset_index()
)

failed_ip_counts.columns = ["IP Address", "Failed Attempts"]

st.bar_chart(
    failed_ip_counts,
    x="IP Address",
    y="Failed Attempts"
)
event_type_counts = (
    security_logs["event_type"]
    .value_counts()
    .reset_index()
)

event_type_counts.columns = ["Event Type", "Total Events"]

st.bar_chart(
    event_type_counts,
    x="Event Type",
    y="Total Events"
)
st.subheader("Brute Force Followed by Successful Login")

suspicious_success_ips = []

for ip in security_logs["ip_address"].dropna().unique():

    ip_logs = security_logs[
        security_logs["ip_address"] == ip
    ].copy()

    ip_logs["timestamp"] = pd.to_datetime(ip_logs["timestamp"])
    ip_logs = ip_logs.sort_values("timestamp")

    failed_count = 0

    for _, log in ip_logs.iterrows():

        if log["event_type"] == "LOGIN_FAILED":
            failed_count += 1

        elif log["event_type"] == "LOGIN_SUCCESS" and failed_count >= 3:
            suspicious_success_ips.append(ip)
            break

if suspicious_success_ips:
    st.error("Possible brute-force attack followed by successful login!")
    st.write("Suspicious IP Addresses:", suspicious_success_ips)
else:
    st.success("No brute-force-followed-by-success pattern detected.")
connection.close()
st.subheader("Security Event Timeline")

timeline = security_logs.copy()

timeline["timestamp"] = pd.to_datetime(timeline["timestamp"])

timeline = timeline.sort_values("timestamp")

st.line_chart(
    timeline,
    x="timestamp",
    y="log_id"
)
st.subheader("Filter Security Events")

event_types = ["ALL"] + security_logs["event_type"].dropna().unique().tolist()

selected_event = st.selectbox(
    "Select Event Type",
    event_types
)

if selected_event == "ALL":
    event_filtered_logs = security_logs
else:
    event_filtered_logs = security_logs[
        security_logs["event_type"] == selected_event
    ]

st.dataframe(event_filtered_logs, width="stretch")
# Get latest heartbeat for each device
latest_heartbeats = (
    heartbeats.sort_values("timestamp")
    .drop_duplicates("ip_address", keep="last")
)

# Match heartbeat records with assets
heartbeat_report = assets.merge(
    latest_heartbeats,
    on="ip_address",
    how="left"
)

# Check heartbeat status
def get_heartbeat_status(row):

    if pd.isna(row["timestamp"]):
        return "NO HEARTBEAT"

    last_time = pd.to_datetime(row["timestamp"])
    delay = (datetime.now() - last_time).total_seconds() / 60

    if delay > 5:
        return "DELAYED"

    return "HEALTHY"


heartbeat_report["heartbeat_status"] = heartbeat_report.apply(
    get_heartbeat_status,
    axis=1
)


# Count security logs for each device
log_counts = (
    security_logs.groupby("ip_address")
    .size()
    .reset_index(name="log_count")
)

# Combine heartbeat and log information
risk_report = heartbeat_report.merge(
    log_counts,
    on="ip_address",
    how="left"
)

risk_report["log_count"] = risk_report["log_count"].fillna(0)


# Calculate risk score
def calculate_risk(row):

    score = 0
    reasons = []

    if row["log_count"] == 0:
        score += 40
        reasons.append("Missing security logs")

    if pd.isna(row["timestamp"]):
        score += 30
        reasons.append("No heartbeat received")

    else:
        if row["heartbeat_status"] == "DELAYED":
            score += 20
            reasons.append("Delayed heartbeat")

        if row["agent_status"] == "ERROR":
            score += 30
            reasons.append("Unhealthy monitoring agent")

    return pd.Series([score, ", ".join(reasons)])


risk_report[["risk_score", "risk_reasons"]] = risk_report.apply(
    calculate_risk,
    axis=1
)


# Classify severity
def get_severity(score):

    if score <= 20:
        return "LOW"
    elif score <= 49:
        return "MEDIUM"
    else:
        return "HIGH"


risk_report["severity"] = risk_report["risk_score"].apply(get_severity)


# Generate remediation recommendations
def get_recommendation(row):

    recommendations = []

    if row["log_count"] == 0:
        recommendations.append("Configure security log collection")

    if pd.isna(row["timestamp"]):
        recommendations.append("Install or reconnect monitoring agent")

    else:
        if row["heartbeat_status"] == "DELAYED":
            recommendations.append("Investigate delayed heartbeat")

        if row["agent_status"] == "ERROR":
            recommendations.append("Repair unhealthy monitoring agent")

    if not recommendations:
        return "No immediate action required"

    return ", ".join(recommendations)


risk_report["recommendation"] = risk_report.apply(
    get_recommendation,
    axis=1
)

# Count security logs for each device
log_counts = (
    security_logs.groupby("ip_address")
    .size()
    .reset_index(name="log_count")
)

# Combine heartbeat and log information
risk_report = heartbeat_report.merge(
    log_counts,
    on="ip_address",
    how="left"
)

risk_report["log_count"] = risk_report["log_count"].fillna(0)


# Calculate risk score
def calculate_risk(row):

    score = 0
    reasons = []

    if row["log_count"] == 0:
        score += 40
        reasons.append("Missing security logs")

    if pd.isna(row["timestamp"]):
        score += 30
        reasons.append("No heartbeat received")

    else:
        if row["heartbeat_status"] == "DELAYED":
            score += 20
            reasons.append("Delayed heartbeat")

        if row["agent_status"] == "ERROR":
            score += 30
            reasons.append("Unhealthy monitoring agent")

    return pd.Series([score, ", ".join(reasons)])


risk_report[["risk_score", "risk_reasons"]] = risk_report.apply(
    calculate_risk,
    axis=1
)


# Classify severity
def get_severity(score):

    if score <= 20:
        return "LOW"
    elif score <= 49:
        return "MEDIUM"
    else:
        return "HIGH"


risk_report["severity"] = risk_report["risk_score"].apply(get_severity)

# Generate remediation recommendations
def get_recommendation(row):

    recommendations = []

    if row["log_count"] == 0:
        recommendations.append("Configure security log collection")

    if pd.isna(row["timestamp"]):
        recommendations.append("Reconnect monitoring agent")

    else:
        if row["heartbeat_status"] == "DELAYED":
            recommendations.append("Investigate delayed heartbeat")

        if row["agent_status"] == "ERROR":
            recommendations.append("Repair unhealthy monitoring agent")

    if not recommendations:
        return "No immediate action required"

    return ", ".join(recommendations)


risk_report["recommendation"] = risk_report.apply(
    get_recommendation,
    axis=1
)

# Device Risk Summary
st.subheader("Device Risk Summary")

high_count = (risk_report["severity"] == "HIGH").sum()
medium_count = (risk_report["severity"] == "MEDIUM").sum()
low_count = (risk_report["severity"] == "LOW").sum()

col1, col2, col3 = st.columns(3)

col1.metric("High Risk Devices", high_count)
col2.metric("Medium Risk Devices", medium_count)
col3.metric("Low Risk Devices", low_count)


col1, col2, col3, col4, col5 = st.columns(5)

col1.metric("Total Assets", len(assets))

col2.metric("Total Heartbeats", len(heartbeats))

healthy = len(heartbeats[heartbeats["agent_status"] == "HEALTHY"])

col3.metric("Healthy Heartbeat Records", healthy)

unhealthy = len(heartbeats[heartbeats["agent_status"] == "ERROR"])

col4.metric("Unhealthy Heartbeat Records", unhealthy)

logged_ips = security_logs["ip_address"].unique()

missing_devices = assets[
    ~assets["ip_address"].isin(logged_ips)
]

col5.metric("Missing Log Devices", len(missing_devices))
st.subheader("Devices Missing Security Logs")

if len(missing_devices) > 0:
    st.dataframe(missing_devices, width="stretch")
else:
    st.success("All devices are sending security logs!")
st.subheader("Asset Inventory")
st.dataframe(assets, use_container_width=True)

st.subheader("Heartbeat Records")
st.dataframe(heartbeats, use_container_width=True)


# Security Log Analysis
st.subheader("Security Log Analysis")

# Security Event Statistics
st.subheader("Security Event Statistics")

event_counts = (
    security_logs["ip_address"]
    .value_counts()
    .reset_index()
)

event_counts.columns = ["IP Address", "Total Events"]

st.bar_chart(
    event_counts,
    x="IP Address",
    y="Total Events"
)


selected_ip = st.selectbox(
    "Filter Security Logs by IP",
    ["ALL"] + security_logs["ip_address"].dropna().unique().tolist()
)

if selected_ip == "ALL":
    filtered_logs = security_logs
else:
    filtered_logs = security_logs[
        security_logs["ip_address"] == selected_ip
    ]

st.dataframe(
    filtered_logs,
    width="stretch"
)


st.subheader("Heartbeat Monitoring Status")

st.dataframe(
    heartbeat_report[
        ["device_name", "ip_address", "timestamp", "heartbeat_status"]
    ],
    width="stretch"
)



st.subheader("Filter Devices by Risk")

selected_severity = st.selectbox(
    "Choose Risk Level",
    ["ALL", "HIGH", "MEDIUM", "LOW"]
)

if selected_severity == "ALL":
    filtered_report = risk_report
else:
    filtered_report = risk_report[
        risk_report["severity"] == selected_severity
    ]


# Search devices by name or IP address
st.subheader("Search Devices")

search_query = st.text_input(
    "Enter device name or IP address"
)

if search_query:
    filtered_report = filtered_report[
        filtered_report["device_name"].str.contains(
            search_query, case=False, na=False
        )
        |
        filtered_report["ip_address"].str.contains(
            search_query, case=False, na=False
        )
    ]

st.subheader("Device Risk Assessment")
st.dataframe(
    filtered_report[
        [
            "asset_id",
            "device_name",
            "ip_address",
            "risk_score",
            "severity",
            "risk_reasons",
            "recommendation"
        ]  
    ],
    width="stretch"
)

st.subheader("Risk Distribution")

risk_counts = risk_report["severity"].value_counts()

st.bar_chart(risk_counts)

# Individual Asset Details
st.subheader("Individual Asset Details")

selected_device = st.selectbox(
    "Select a Device",
    risk_report["device_name"].tolist()
)

device_details = risk_report[
    risk_report["device_name"] == selected_device
].iloc[0]

st.write("### Selected Device Information")

col1, col2, col3 = st.columns(3)

col1.metric("Risk Score", device_details["risk_score"])
col2.metric("Severity", device_details["severity"])
col3.metric("Security Logs", int(device_details["log_count"]))

st.write("**Asset ID:**", device_details["asset_id"])
st.write("**Device Name:**", device_details["device_name"])
st.write("**IP Address:**", device_details["ip_address"])
st.write("**Operating System:**", device_details["operating_system"])
st.write("**Heartbeat Status:**", device_details["heartbeat_status"])
st.write("**Agent Status:**", device_details["agent_status"])
st.write("**Risk Reasons:**", device_details["risk_reasons"])
st.write("**Recommendation:**", device_details["recommendation"])

# Export Risk Assessment Report
st.subheader("Export Security Report")

csv_report = risk_report.to_csv(index=False)

st.download_button(
    label="Download Risk Assessment Report",
    data=csv_report,
    file_name="security_risk_report.csv",
    mime="text/csv"
)
# Unknown Device Detection

st.subheader("Unknown Device Detection")

known_ips = set(assets["ip_address"].dropna())

observed_ips = set(security_logs["ip_address"].dropna())

unknown_ips = observed_ips - known_ips

if unknown_ips:
    st.warning("Unknown devices detected!")

    st.write("IP addresses not found in asset inventory:")

    for ip in sorted(unknown_ips):
        st.write(ip)
else:
    st.success("No unknown devices detected.")