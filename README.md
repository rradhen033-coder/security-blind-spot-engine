# Security Blind Spot Detection Engine

## Overview
The Security Blind Spot Detection Engine is a Python-based cybersecurity project that identifies gaps in an organization's security monitoring system.

It helps identify devices that are missing security logs, have delayed heartbeats, or have unhealthy monitoring agents.

## Features
- Asset inventory management
- Security log collection and analysis
- Missing security log detection
- Heartbeat monitoring
- Unhealthy agent detection
- Device risk scoring
- Failed login investigation
- Suspicious login activity detection
- Unknown device detection
- Interactive Streamlit dashboard
- CSV report export

## Technologies Used
- Python
- SQLite
- Streamlit
- Pandas
- Git and GitHub

## Project Structure
- `collectors/` – Security log collection
- `dashboard/` – Streamlit dashboard
- `data/` – Asset inventory data
- `database/` – Database operations
- `detection/` – Security detection and risk scoring
- `tests/` – Automated tests

## How to Run

1. Clone the repository.
2. Create and activate a virtual environment.
3. Install dependencies:

```bash
pip install -r requirements.txt
```

4. Run the dashboard:

```bash
streamlit run dashboard/app.py
```

## Project Status
Core detection features and dashboard implemented. Testing and documentation are in progress.

## Disclaimer
This project uses sample data for educational and demonstration purposes. It is not a replacement for an enterprise SIEM or EDR platform.