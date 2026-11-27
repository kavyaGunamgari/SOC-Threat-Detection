
import pandas as pd

from src.threat_detector import (
    detect_brute_force,
    detect_port_scan,
    detect_time_based_brute_force
)


def test_brute_force_detection(tmp_path):
    data = pd.DataFrame({
        "timestamp": ["2026-11-27 09:00:00"] * 5,
        "username": ["admin"] * 5,
        "ip_address": ["10.0.0.5"] * 5,
        "status": ["failed"] * 5
    })

    file = tmp_path / "login.csv"
    data.to_csv(file, index=False)

    result = detect_brute_force(file)

    assert len(result) == 1
    assert result.iloc[0]["severity"] == "HIGH"


def test_port_scan_detection(tmp_path):
    data = pd.DataFrame({
        "timestamp": ["2026-11-27 10:00:00"] * 7,
        "source_ip": ["10.0.0.8"] * 7,
        "destination_port": [21, 22, 23, 25, 53, 80, 443],
        "protocol": ["TCP"] * 7
    })

    file = tmp_path / "network.csv"
    data.to_csv(file, index=False)

    result = detect_port_scan(file)

    assert len(result) == 1
    assert result.iloc[0]["severity"] == "HIGH"


def test_time_based_brute_force(tmp_path):
    data = pd.DataFrame({
        "timestamp": [
            "2026-11-27 09:00:00",
            "2026-11-27 09:01:00",
            "2026-11-27 09:02:00",
            "2026-11-27 09:03:00",
            "2026-11-27 09:04:00"
        ],
        "username": ["admin"] * 5,
        "ip_address": ["10.0.0.9"] * 5,
        "status": ["failed"] * 5
    })

    file = tmp_path / "login.csv"
    data.to_csv(file, index=False)

    result = detect_time_based_brute_force(file)

    assert len(result) == 1
    assert result.iloc[0]["severity"] == "HIGH"
