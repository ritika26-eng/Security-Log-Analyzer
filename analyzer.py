import re
from collections import Counter


def analyze_logs(log_data):
    info_count = 0
    warning_count = 0
    error_count = 0

    failed_logins = []
    suspicious_events = []
    security_alerts = []

    ip_pattern = r"\b(?:\d{1,3}\.){3}\d{1,3}\b"
    ip_addresses = []

    failed_ip_counter = Counter()

    for line in log_data.splitlines():

        upper = line.upper()
        lower = line.lower()

        if "INFO" in upper:
            info_count += 1

        elif "WARNING" in upper:
            warning_count += 1

        elif "ERROR" in upper:
            error_count += 1

        if (
            "failed login" in lower
            or "login failed" in lower
            or "authentication failed" in lower
            or "failed password" in lower
            or "invalid password" in lower
        ):
            failed_logins.append(line)

            ips = re.findall(ip_pattern, line)
            for ip in ips:
                failed_ip_counter[ip] += 1

        if (
            "unauthorized" in lower
            or "attack" in lower
            or "malware" in lower
            or "intrusion" in lower
            or "breach" in lower
        ):
            suspicious_events.append(line)

        ips = re.findall(ip_pattern, line)
        ip_addresses.extend(ips)

    top_ips = Counter(ip_addresses)

    # -----------------------------
    # SECURITY ALERT ENGINE
    # -----------------------------

    # Brute-force detection
    for ip, count in failed_ip_counter.items():
        if count >= 3:
            security_alerts.append(
                f"🔴 BRUTE FORCE: {count} failed logins detected from {ip}"
            )

    # Unauthorized access
    for event in suspicious_events:
        if "unauthorized" in event.lower():
            security_alerts.append(
                "🔴 CRITICAL: Unauthorized access detected."
            )

    # Excessive errors
    if error_count >= 5:
        security_alerts.append(
            f"🟠 HIGH: {error_count} ERROR events detected."
        )

    # Excessive warnings
    if warning_count >= 5:
        security_alerts.append(
            f"🟡 MEDIUM: {warning_count} WARNING events detected."
        )

    # High-frequency IPs
    for ip, count in top_ips.items():
        if count >= 10:
            security_alerts.append(
                f"🟠 HIGH: IP {ip} appeared {count} times."
            )

    if not security_alerts:
        security_alerts.append(
            "✅ No major security threats detected."
        )

    return (
        info_count,
        warning_count,
        error_count,
        failed_logins,
        top_ips,
        security_alerts,
    )