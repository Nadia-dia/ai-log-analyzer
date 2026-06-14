from fpdf import FPDF


def _generate_conclusion(stats: dict) -> str:
    parts = []
    rate = stats["anomaly_rate"]
    total = stats["total_events"]
    anomalies = stats["anomaly_count"]
    ip = stats.get("top_suspect_ip")

    if rate >= 10:
        parts.append(
            f"A high proportion of activity ({rate}%) was flagged as anomalous, "
            "indicating a significant security concern that requires immediate investigation."
        )
    elif rate >= 5:
        parts.append(
            f"{rate}% of activity was flagged as anomalous. "
            "This level warrants closer investigation to rule out intrusion attempts."
        )
    else:
        parts.append(
            f"A low anomaly rate of {rate}% was detected, "
            "suggesting mostly normal activity with minor deviations."
        )

    if ip:
        parts.append(
            f"IP address {ip} was the most frequent source of suspicious events "
            "and should be investigated or blocked at the firewall."
        )

    if anomalies > 0:
        parts.append(
            f"Out of {total} total event windows analyzed, {anomalies} were classified "
            "as anomalous by the Isolation Forest model. "
            "Anomalous windows are defined as those whose activity pattern deviates "
            "significantly from the baseline established across the log file."
        )

    if rate < 1:
        parts.append(
            "No immediate action is required, but continued monitoring is recommended."
        )

    return " ".join(parts)


def build_pdf_report(stats: dict, top_events: list) -> bytes:
    pdf = FPDF()
    pdf.set_margins(20, 20, 20)
    pdf.add_page()
    effective_width = pdf.w - pdf.l_margin - pdf.r_margin

    # Title
    pdf.set_font("Helvetica", "B", 16)
    pdf.set_text_color(15, 23, 42)
    pdf.cell(effective_width, 10, "Security Log Analysis Report")
    pdf.ln(12)

    # File metadata
    pdf.set_font("Helvetica", "", 10)
    pdf.set_text_color(100, 116, 139)
    pdf.cell(effective_width, 6, f"File: {stats['filename']}")
    pdf.ln(6)
    analyzed = (stats["analyzed_at"] or "")[:19].replace("T", " ")
    pdf.cell(effective_width, 6, f"Analyzed: {analyzed} UTC")
    pdf.ln(12)

    # Summary section
    pdf.set_text_color(15, 23, 42)
    pdf.set_font("Helvetica", "B", 12)
    pdf.cell(effective_width, 8, "Summary")
    pdf.ln(10)

    pdf.set_font("Helvetica", "", 10)
    summary_rows = [
        ("Total Event Windows", str(stats["total_events"])),
        ("Anomalies Detected", str(stats["anomaly_count"])),
        ("Anomaly Rate", f"{stats['anomaly_rate']}%"),
        ("Top Suspect IP", stats["top_suspect_ip"] or "N/A"),
    ]
    label_w = 60
    for label, value in summary_rows:
        pdf.set_text_color(100, 116, 139)
        pdf.cell(label_w, 7, label)
        pdf.set_text_color(15, 23, 42)
        pdf.cell(effective_width - label_w, 7, value)
        pdf.ln(7)
    pdf.ln(6)

    # Conclusions section
    pdf.set_font("Helvetica", "B", 12)
    pdf.set_text_color(15, 23, 42)
    pdf.cell(effective_width, 8, "Conclusions")
    pdf.ln(10)
    pdf.set_font("Helvetica", "", 10)
    pdf.multi_cell(effective_width, 6, _generate_conclusion(stats))
    pdf.ln(8)

    # Top anomalies table
    if top_events:
        pdf.set_font("Helvetica", "B", 12)
        pdf.set_text_color(15, 23, 42)
        pdf.cell(effective_width, 8, "Top Anomalies (by Score)")
        pdf.ln(10)

        col_w = [42, 32, 28, 20, effective_width - 42 - 32 - 28 - 20]
        headers = ["Timestamp", "Source IP", "Username", "Score", "Event Info"]

        pdf.set_font("Helvetica", "B", 8)
        pdf.set_fill_color(30, 41, 59)
        pdf.set_text_color(226, 232, 240)
        for w, h in zip(col_w, headers):
            pdf.cell(w, 7, h, border=1, fill=True)
        pdf.ln()

        pdf.set_font("Helvetica", "", 7)
        for ev in top_events:
            pdf.set_text_color(15, 23, 42)
            ts = (ev.get("timestamp") or "")[:19]
            ip = (ev.get("source_ip") or "")[:20]
            user = (ev.get("username") or "")[:16]
            score = f"{ev.get('anomaly_score', 0.0):.3f}"
            msg = (ev.get("message") or "")[:35]
            for val, w in zip([ts, ip, user, score, msg], col_w):
                pdf.cell(w, 6, val, border=1)
            pdf.ln()

    return bytes(pdf.output())
