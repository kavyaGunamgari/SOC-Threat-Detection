
import pandas as pd
from src.database import initialize_database, save_alerts


def detect_brute_force(log_file, threshold=5):
    # Read security logs
    logs = pd.read_csv(log_file)

    # Select failed login attempts
    failed_logs = logs[logs["status"] == "failed"]

    # Count failed attempts from each IP
    failed_counts = (
        failed_logs.groupby("ip_address")
        .size()
        .reset_index(name="failed_attempts")
    )

    # Identify suspicious IP addresses
    alerts = failed_counts[
        failed_counts["failed_attempts"] >= threshold
    ].copy()

    # Assign severity
    alerts["severity"] = alerts["failed_attempts"].apply(
        lambda count: "HIGH" if count >= 5 else "MEDIUM"
    )

    return alerts


def detect_time_based_brute_force(log_file, threshold=5, window_minutes=5):
    logs = pd.read_csv(log_file)

    logs["timestamp"] = pd.to_datetime(logs["timestamp"])

    failed_logs = logs[logs["status"] == "failed"].copy()

    alerts = []

    for ip, group in failed_logs.groupby("ip_address"):
        group = group.sort_values("timestamp")

        times = group["timestamp"].tolist()

        for i in range(len(times)):
            start_time = times[i]
            end_time = start_time + pd.Timedelta(minutes=window_minutes)

            attempts = sum(
                start_time <= time <= end_time
                for time in times
            )

            if attempts >= threshold:
                alerts.append({
                    "ip_address": ip,
                    "failed_attempts": attempts,
                    "severity": "HIGH",
                    "detection_type": "Time-based brute force"
                })
                break

    return pd.DataFrame(alerts)


def detect_port_scan(log_file, threshold=7):
    logs = pd.read_csv(log_file)

    scan_counts = (
        logs.groupby("source_ip")["destination_port"]
        .nunique()
        .reset_index(name="unique_ports")
    )

    alerts = scan_counts[
        scan_counts["unique_ports"] >= threshold
    ].copy()

    alerts["severity"] = "HIGH"
    alerts["detection_type"] = "Possible Port Scan"

    return alerts




if __name__ == "__main__":
    results = detect_brute_force("data/login_logs.csv")


    initialize_database()

    if results.empty:
        print("No brute-force activity detected.")
    else:
        print("BRUTE FORCE ATTACKS DETECTED!")
        print(results.to_string(index=False))


        save_alerts(results)
