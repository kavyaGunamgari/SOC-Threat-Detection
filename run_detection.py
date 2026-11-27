
from src.threat_detector import (
    detect_brute_force,
    detect_port_scan
)

from src.database import (
    initialize_database,
    save_alerts,
    save_port_scan_alerts
)

initialize_database()

# Detect brute-force attacks
brute_force_alerts = detect_brute_force(
    "data/login_logs.csv"
)

if not brute_force_alerts.empty:
    save_alerts(brute_force_alerts)

# Detect port scans
port_scan_alerts = detect_port_scan(
    "data/network_logs.csv"
)

if not port_scan_alerts.empty:
    save_port_scan_alerts(port_scan_alerts)

print("\nAll detection tasks completed!")
