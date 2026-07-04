import csv
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
)


def export_csv(
    filename,
    info,
    warning,
    error,
    failed_logins,
    ip_counter,
    threat_score,
):
    with open(filename, "w", newline="", encoding="utf-8") as file:
        writer = csv.writer(file)

        writer.writerow(["SECURITY LOG ANALYZER REPORT"])
        writer.writerow([])

        writer.writerow(["Summary"])
        writer.writerow(["INFO", info])
        writer.writerow(["WARNING", warning])
        writer.writerow(["ERROR", error])
        writer.writerow(["FAILED LOGINS", len(failed_logins)])
        writer.writerow(["UNIQUE IPs", len(ip_counter)])
        writer.writerow(["THREAT SCORE", threat_score])

        writer.writerow([])
        writer.writerow(["FAILED LOGIN ATTEMPTS"])

        if failed_logins:
            for item in failed_logins:
                writer.writerow([item])
        else:
            writer.writerow(["No failed login attempts found"])

        writer.writerow([])
        writer.writerow(["TOP IP ADDRESSES"])

        if ip_counter:
            writer.writerow(["IP ADDRESS", "COUNT"])

            for ip, count in ip_counter.most_common():
                writer.writerow([ip, count])
        else:
            writer.writerow(["No IP addresses found"])


def export_pdf(
    filename,
    info,
    warning,
    error,
    failed_logins,
    ip_counter,
    threat_score,
):
    document = SimpleDocTemplate(filename, pagesize=A4)

    styles = getSampleStyleSheet()

    elements = []

    elements.append(
        Paragraph("<b>Security Log Analyzer Report</b>", styles["Title"])
    )

    elements.append(Spacer(1, 20))

    summary = [
        ["Metric", "Value"],
        ["INFO", str(info)],
        ["WARNING", str(warning)],
        ["ERROR", str(error)],
        ["FAILED LOGINS", str(len(failed_logins))],
        ["UNIQUE IPs", str(len(ip_counter))],
        ["THREAT SCORE", str(threat_score)],
    ]

    table = Table(summary)

    table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.darkblue),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("GRID", (0, 0), (-1, -1), 1, colors.black),
                ("BACKGROUND", (0, 1), (-1, -1), colors.beige),
                ("BOTTOMPADDING", (0, 0), (-1, 0), 10),
            ]
        )
    )

    elements.append(table)

    elements.append(Spacer(1, 20))

    elements.append(
        Paragraph("<b>Failed Login Attempts</b>", styles["Heading2"])
    )

    if failed_logins:
        for line in failed_logins:
            elements.append(Paragraph(line, styles["BodyText"]))
    else:
        elements.append(
            Paragraph("No failed login attempts found.", styles["BodyText"])
        )

    elements.append(Spacer(1, 20))

    elements.append(
        Paragraph("<b>Top IP Addresses</b>", styles["Heading2"])
    )

    ip_rows = [["IP Address", "Count"]]

    if ip_counter:
        for ip, count in ip_counter.most_common():
            ip_rows.append([ip, str(count)])
    else:
        ip_rows.append(["No IP addresses found", "-"])

    ip_table = Table(ip_rows)

    ip_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.darkgreen),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("GRID", (0, 0), (-1, -1), 1, colors.black),
                ("BACKGROUND", (0, 1), (-1, -1), colors.whitesmoke),
            ]
        )
    )

    elements.append(ip_table)

    document.build(elements)