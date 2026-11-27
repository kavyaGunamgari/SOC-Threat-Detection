
import sqlite3


def initialize_database():
    connection = sqlite3.connect("soc_database.db")

    cursor = connection.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS security_alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ip_address TEXT NOT NULL,
            failed_attempts INTEGER,
            severity TEXT,
            detected_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)

    connection.commit()
    connection.close()

    print("Security database initialized successfully!")


def save_alerts(alerts):
    connection = sqlite3.connect("soc_database.db")

    for _, alert in alerts.iterrows():
        connection.execute("""
            INSERT INTO security_alerts
            (ip_address, failed_attempts, severity)
            VALUES (?, ?, ?)
        """, (
            alert["ip_address"],
            int(alert["failed_attempts"]),
            alert["severity"]
        ))

    connection.commit()
    connection.close()

    print("Security alerts saved successfully!")



def save_port_scan_alerts(alerts):
    connection = sqlite3.connect("soc_database.db")

    for _, alert in alerts.iterrows():
        connection.execute("""
            INSERT INTO security_alerts
            (ip_address, failed_attempts, severity)
            VALUES (?, ?, ?)
        """, (
            alert["source_ip"],
            int(alert["unique_ports"]),
            alert["severity"]
        ))

    connection.commit()
    connection.close()

    print("Port scan alerts saved successfully!")


def add_attack_type_column():
    connection = sqlite3.connect("soc_database.db")

    cursor = connection.cursor()

    cursor.execute("PRAGMA table_info(security_alerts)")
    columns = [column[1] for column in cursor.fetchall()]

    if "attack_type" not in columns:
        cursor.execute(
            "ALTER TABLE security_alerts ADD COLUMN attack_type TEXT"
        )

    cursor.execute("""
        UPDATE security_alerts
        SET attack_type = 'Brute Force'
        WHERE ip_address = '185.220.101.10'
          AND attack_type IS NULL
    """)

    cursor.execute("""
        UPDATE security_alerts
        SET attack_type = 'Port Scan'
        WHERE ip_address = '45.155.205.20'
          AND attack_type IS NULL
    """)

    connection.commit()
    connection.close()

    print("Attack type column updated successfully!")


if __name__ == "__main__":
    initialize_database()
