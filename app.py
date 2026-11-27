
import streamlit as st
import pandas as pd
import sqlite3
import os

st.set_page_config(
    page_title="SOC Threat Intelligence",
    page_icon="🛡️",
    layout="wide"
)

st.title("🛡️ Security Operations Center")
st.caption("Threat Detection | Security Monitoring | Incident Analysis")

DB_FILE = "soc_database.db"


def load_alerts():
    if not os.path.exists(DB_FILE):
        return pd.DataFrame()

    connection = sqlite3.connect(DB_FILE)

    alerts = pd.read_sql_query(
        "SELECT * FROM security_alerts ORDER BY detected_at DESC",
        connection
    )

    connection.close()
    return alerts


alerts = load_alerts()

if alerts.empty:
    st.warning("No security incidents found.")

else:
    # Sidebar filters
    st.sidebar.title("SOC Controls")

    attack_types = alerts["attack_type"].dropna().unique().tolist()

    selected_attacks = st.sidebar.multiselect(
        "Filter Attack Type",
        attack_types,
        default=attack_types
    )

    filtered = alerts[
        alerts["attack_type"].isin(selected_attacks)
    ]

    # Dashboard metrics
    total = len(filtered)
    high = len(filtered[filtered["severity"] == "HIGH"])
    medium = len(filtered[filtered["severity"] == "MEDIUM"])
    unique_ips = filtered["ip_address"].nunique()

    col1, col2, col3, col4 = st.columns(4)

    col1.metric("Total Incidents", total)
    col2.metric("High Severity", high)
    col3.metric("Medium Severity", medium)
    col4.metric("Unique IPs", unique_ips)

    st.divider()

    # Attack distribution
    left, right = st.columns(2)

    with left:
        st.subheader("Attack Distribution")

        attack_counts = filtered["attack_type"].value_counts()

        st.bar_chart(attack_counts)

    with right:
        st.subheader("Threat Severity")

        severity_counts = filtered["severity"].value_counts()

        st.bar_chart(severity_counts)

    st.divider()

    # Incident table
    st.subheader("Security Incident History")

    st.dataframe(
        filtered,
        use_container_width=True,
        hide_index=True
    )

    # IP investigation
    st.subheader("IP Address Investigation")

    for ip in filtered["ip_address"].unique():
        with st.expander(f"Investigate IP: {ip}"):

            details = filtered[
                filtered["ip_address"] == ip
            ]

            st.write("Total recorded incidents:", len(details))

            st.dataframe(
                details,
                use_container_width=True,
                hide_index=True
            )

    # Download report
    csv = filtered.to_csv(index=False)

    st.download_button(
        label="Download Security Incident Report",
        data=csv,
        file_name="soc_security_report.csv",
        mime="text/csv"
    )

st.sidebar.divider()
st.sidebar.success("SOC Monitoring Dashboard")
st.sidebar.caption("Version 2.0")
