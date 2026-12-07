# 🛡️ Security Blind Spot Detection Engine

## Overview

The Security Blind Spot Detection Engine is a Python-based cybersecurity monitoring project designed to identify visibility gaps in an organization's security monitoring environment.

It monitors an asset inventory, analyzes security logs, tracks endpoint heartbeats, detects monitoring failures, and assigns risk scores to devices.

The project demonstrates how organizations can identify devices that may be operating without adequate security monitoring.

## Features

- **Asset Inventory Management** – Maintains information about monitored devices.
- **Security Log Collection** – Collects authentication events from sample log files.
- **Missing Log Detection** – Identifies devices that are not generating security logs.
- **Heartbeat Monitoring** – Monitors endpoint heartbeat activity.
- **Unhealthy Agent Detection** – Identifies monitoring agents reporting errors.
- **Device Risk Scoring** – Assigns risk scores based on monitoring gaps.
- **Failed Login Investigation** – Analyzes failed authentication attempts.
- **Suspicious Login Detection** – Identifies repeated failed login activity.
- **Unknown Device Detection** – Identifies IP addresses not found in the asset inventory.
- **Interactive Dashboard** – Displays security monitoring information through Streamlit.
- **CSV Report Export** – Allows users to export dashboard reports.

## Technologies Used

| Technology | Purpose |
|---|---|
| Python | Core programming and detection logic |
| SQLite | Database management |
| Streamlit | Interactive dashboard |
| Pandas | Data analysis |
| Git | Version control |
| GitHub | Project hosting |

## Risk Scoring

The project uses a simple rule-based scoring model:

| Detection | Risk Points |
|---|---:|
| Missing security logs | +40 |
| No heartbeat received | +30 |
| Delayed heartbeat | +20 |
| Unhealthy monitoring agent | +30 |

Severity levels:

- LOW: 0–20
- MEDIUM: 21–49
- HIGH: 50 and above

These weights are configurable project rules for demonstration purposes.

## Project Structure

```text
security-blind-spot-detection-engine/
│
├── collectors/
│   ├── log_collector.py
│   ├── sample_auth.log
│   └── sample_heartbeat.log
│
├── dashboard/
│   └── app.py
│
├── data/
│   └── assets.csv
│
├── database/
│   ├── __init__.py
│   └── database.py
│
├── detection/
│   └── risk_scoring.py
│
├── tests/
│   ├── test_database.py
│   └── test_detection.py
│
├── requirements.txt
├── README.md
└── .gitignore
```

## Installation and Setup

### 1. Clone the repository

```bash
git clone https://github.com/rradhen033-coder/security-blind-spot-engine.git
```

### 2. Navigate into the project

```bash
cd security-blind-spot-engine
```

### 3. Create a virtual environment

```bash
python3 -m venv venv
```

### 4. Activate the environment

```bash
source venv/bin/activate
```

### 5. Install dependencies

```bash
pip install -r requirements.txt
```

### 6. Run the log collector

```bash
python -m collectors.log_collector
```

### 7. Run the risk scoring engine

```bash
python detection/risk_scoring.py
```

### 8. Launch the dashboard

```bash
streamlit run dashboard/app.py
```

Open `http://localhost:8501` in your browser.

## Automated Testing

The project includes automated tests for database structure and detection functions.

Run the test suite:

```bash
python -m unittest discover -s tests -v
```

**Latest test result: 12 tests passed.**

- Database table and column validation
- Asset inventory validation
- Login event validation
- Missing security log detection
- Heartbeat monitoring detection
- Unhealthy agent detection

## Project Status

Core implementation completed, including security log collection, monitoring gap detection, device risk scoring, an interactive dashboard, and automated testing.

Further improvements may include real endpoint telemetry integration, stronger detection logic, and integration with enterprise monitoring platforms.

## Disclaimer

This project uses sample data for educational and demonstration purposes. It is not a replacement for an enterprise SIEM, EDR, or security monitoring platform.


## Dashboard Screenshots

### 1. Dashboard Overview
![Dashboard Overview](screenshots/dashboard-overview.png)

### 2. Risk Summary and Asset Inventory
![Risk Summary and Inventory](screenshots/risk-summary-and-inventory.png)

### 3. Individual Risk Assessment
![Risk Assessment Details](screenshots/risk-assessment-details.png)

### 4. Failed Login Investigation
![Failed Login Investigation](screenshots/failed-login-investigation.png)
