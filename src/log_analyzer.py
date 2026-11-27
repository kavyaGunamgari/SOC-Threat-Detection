
import pandas as pd
import ipaddress


def analyze_ip_addresses(log_file):
    logs = pd.read_csv(log_file)

    results = []

    for ip in logs["ip_address"].dropna().unique():
        try:
            address = ipaddress.ip_address(ip)

            results.append({
                "ip_address": ip,
                "ip_type": "Private" if address.is_private else "Public",
                "is_global": address.is_global
            })

        except ValueError:
            print(f"Invalid IP address found: {ip}")

    return pd.DataFrame(results)


if __name__ == "__main__":
    results = analyze_ip_addresses("data/login_logs.csv")

    print("\nIP ADDRESS ANALYSIS")
    print(results.to_string(index=False))
