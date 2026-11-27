# 🛡️ SOC Threat Detection & Monitoring System

A Python-based Security Operations Center (SOC) project that analyzes simulated login and network logs to identify suspicious activities and generate security alerts.

## 🚀 Project Overview

This project demonstrates basic security monitoring and threat detection techniques using Python, Pandas, SQLite, and Streamlit.

## 🔍 Key Features

- **Brute Force Detection:** Identifies repeated failed login attempts.
- **Time-Based Detection:** Detects repeated login failures within a specified time window.
- **Port Scan Detection:** Identifies suspicious activity involving multiple destination ports.
- **IP Analysis:** Identifies public and private IP addresses.
- **SQLite Database:** Stores detected security alerts.
- **SOC Dashboard:** Displays incidents, severity levels, and attack distribution.
- **Report Export:** Downloads security incident reports as CSV files.
- **Automated Testing:** Uses Pytest to test detection functionality.

## 🧰 Technologies Used

- Python
- Pandas
- Streamlit
- SQLite
- Matplotlib
- Pytest
- Git and GitHub

## 📁 Project Structure

```text
SOC-Threat-Detection/
│
├── data/
│   ├── login_logs.csv
│   └── network_logs.csv
│
├── src/
│   ├── log_analyzer.py
│   ├── threat_detector.py
│   └── database.py
│
├── tests/
│   └── test_detector.py
│
├── reports/
├── screenshots/
├── logs/
├── app.py
├── run_detection.py
├── requirements.txt
└── README.md
```

## ⚙️ Installation

1. Clone the repository:

```bash
git clone YOUR_GITHUB_REPOSITORY_URL
```

2. Open the project folder:

```bash
cd SOC-Threat-Detection
```

3. Create a virtual environment:

```bash
python -m venv venv
```

4. Activate it on Windows:

```bash
venv\Scripts\activate
```

5. Install dependencies:

```bash
pip install -r requirements.txt
```

## ▶️ Run the Project

Run threat detection:

```bash
python run_detection.py
```

Launch the SOC dashboard:

```bash
streamlit run app.py
```

Open the local address displayed in the terminal.

## 🧪 Run Tests

```bash
python -m pytest -v
```
## 📸 Project Screenshots

### SOC Dashboard – Overview
![SOC Dashboard](screenshots/soc-dashboard1.png.jpeg)

### SOC Dashboard – Security Incidents
![Security Incidents](screenshots/soc-dashboard2.png.jpeg)

### SOC Dashboard – Threat Monitoring
![Threat Monitoring](screenshots/soc-dashboard3.png.jpeg)

## 📊 Project Purpose

This project was developed for learning and demonstrating foundational SOC analyst skills, including log analysis, suspicious activity detection, alert management, and security monitoring.

**Note:** This project uses simulated log data and rule-based detection. It is an educational portfolio project, not a production security monitoring platform.