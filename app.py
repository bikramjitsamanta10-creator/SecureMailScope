import io
import json
import os
import sys
import tempfile

# Force local directory path resolution
PROJECT_ROOT = os.path.dirname(os.path.abspath(__file__))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

import streamlit as st
import pcap_engine
import cert_analyzer
import ai_engine

from reportlab.lib.pagesizes import letter
from reportlab.platypus import SimpleDocTemplate, Paragraph, Table, TableStyle, HRFlowable
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib import colors


def generate_pdf_report(report_data):
    """Generates a formatted PDF audit report using ReportLab."""
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(
        buffer,
        pagesize=letter,
        rightMargin=36,
        leftMargin=36,
        topMargin=36,
        bottomMargin=36
    )
    story = []
    styles = getSampleStyleSheet()

    # Document Header Styles
    title_style = ParagraphStyle(
        'DocTitle',
        parent=styles['Heading1'],
        fontName='Helvetica-Bold',
        fontSize=20,
        leading=24,
        textColor=colors.HexColor("#0F172A"),
        spaceAfter=4
    )

    subtitle_style = ParagraphStyle(
        'DocSubtitle',
        parent=styles['Normal'],
        fontName='Helvetica',
        fontSize=9,
        leading=13,
        textColor=colors.HexColor("#475569"),
        spaceAfter=12
    )

    # Table Cell Typography Styles
    cell_header = ParagraphStyle('CH', parent=styles['Normal'], fontName='Helvetica-Bold', fontSize=9, leading=11, textColor=colors.white)
    cell_body = ParagraphStyle('CB', parent=styles['Normal'], fontName='Helvetica', fontSize=8.5, leading=11, textColor=colors.HexColor("#1E293B"))
    cell_body_bold = ParagraphStyle('CBB', parent=styles['Normal'], fontName='Helvetica-Bold', fontSize=8.5, leading=11, textColor=colors.HexColor("#0F172A"))
    cell_vuln = ParagraphStyle('CV', parent=styles['Normal'], fontName='Helvetica', fontSize=8, leading=10, textColor=colors.HexColor("#B91C1C"))

    # Title Section
    story.append(Paragraph("SecureMailScope Forensic Audit Report", title_style))
    story.append(Paragraph("<b>Analysis Type:</b> Passive Email Traffic Forensic & Cryptographic Audit | <b>Scope:</b> Offline PCAP Evaluation", subtitle_style))
    story.append(HRFlowable(width="100%", thickness=1, color=colors.HexColor("#CBD5E1"), spaceAfter=12))

    # Table Data Construction
    headers = ["Session", "Flow / Stream", "Protocol", "TLS Version", "Status & Score", "Vulnerabilities Identified"]
    table_data = [[Paragraph(h, cell_header) for h in headers]]

    for item in report_data:
        vulns_formatted = "<br/>".join([f"• {v}" for v in item["vulnerabilities"]]) if item["vulnerabilities"] else "[PASS] None (Secure)"
        badge = item.get("status_badge", ai_engine.get_status_badge(item["score"]))
        table_data.append([
            Paragraph(str(item["session"]), cell_body_bold),
            Paragraph(item["flow"], cell_body),
            Paragraph(item["protocol"], cell_body),
            Paragraph(item["tls_version"], cell_body),
            Paragraph(f"{badge} {item['score']}/100", cell_body_bold),
            Paragraph(vulns_formatted, cell_vuln)
        ])

    # Build Table
    pdf_table = Table(table_data, colWidths=[45, 125, 52, 60, 75, 183], repeatRows=1)
    pdf_table.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor("#0F172A")),
        ('VALIGN', (0, 0), (-1, -1), 'TOP'),
        ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
        ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, colors.HexColor("#F8FAFC")]),
        ('TOPPADDING', (0, 0), (-1, -1), 6),
        ('BOTTOMPADDING', (0, 0), (-1, -1), 6),
        ('LEFTPADDING', (0, 0), (-1, -1), 6),
        ('RIGHTPADDING', (0, 0), (-1, -1), 6),
    ]))

    story.append(pdf_table)
    doc.build(story)
    buffer.seek(0)
    return buffer.getvalue()


def _activate_sample_pcap():
    st.session_state["active_pcap_source"] = "sample"


def _activate_uploaded_pcap():
    st.session_state["active_pcap_source"] = "upload"


def _set_suggested_question(question_text: str):
    st.session_state["ai_question_input"] = question_text
    st.session_state["ai_submitted_question"] = question_text


def _submit_typed_question():
    st.session_state["ai_submitted_question"] = st.session_state.get("ai_question_input", "").strip()


def _build_screen_reader_summary(report_data, overall_badge, min_score, avg_score, anomaly_count):
    lines = [
        "SECUREMAILSCOPE PLAIN-TEXT AUDIT SUMMARY",
        f"Overall Status: {overall_badge}",
        f"Total Streams Analyzed: {len(report_data)}",
        f"Minimum Score: {min_score}/100 | Average Score: {avg_score}/100",
        f"ML Isolation Forest Anomalies Flagged: {anomaly_count}",
        "-" * 60,
    ]
    if not report_data:
        lines.append("No SMTP, IMAP, POP3, or TLS streams were detected in this capture.")
        return "\n".join(lines)

    for item in report_data:
        vulns = "; ".join(item["vulnerabilities"]) if item["vulnerabilities"] else "None"
        lines.append(
            f"Session #{item['session']} | {item['status_badge']} | Score: {item['score']}/100 | "
            f"Flow: {item['flow']} | Protocol: {item['protocol']} | TLS: {item['tls_version']} | "
            f"STARTTLS: {item['has_starttls']} | ML Status: {item['ml_status']} | "
            f"Findings: {vulns}"
        )
    return "\n".join(lines)


# Streamlit Interface Configuration
st.set_page_config(page_title="SecureMailScope", layout="wide")
st.title("SecureMailScope: Passive Email Traffic Forensic Framework")
st.caption(
    "Analyze SMTP, IMAP, POP3, and TLS/SSL captures passively with cryptographic scoring, "
    "Isolation Forest anomaly detection, and WCAG AA accessible reporting."
)

sample_pcap_path = os.path.join(PROJECT_ROOT, "real_tls_mail.pcap")

st.button(
    "Load Sample Capture (real_tls_mail.pcap)",
    type="primary",
    on_click=_activate_sample_pcap,
    help="Load the bundled real_tls_mail.pcap sample capture to test the full forensic dashboard in one click.",
)

uploaded_pcap = st.file_uploader(
    "Upload Network Capture (.pcap / .pcapng)",
    type=["pcap", "pcapng"],
    on_change=_activate_uploaded_pcap,
    help="Upload a .pcap or .pcapng capture file (10 MB maximum). Files are validated by magic bytes and deleted immediately after analysis.",
)

active_source = st.session_state.get("active_pcap_source")
sessions = None
validation_error = None

if active_source == "sample":
    if os.path.exists(sample_pcap_path):
        st.info("[PASS] Sample capture loaded (`real_tls_mail.pcap`). Parsing TCP streams and reconstructing TLS handshakes passively...")
        try:
            sessions = pcap_engine.analyze_pcap(sample_pcap_path)
        except Exception as exc:
            validation_error = f"[CRITICAL] Failed to parse sample capture: {exc}"
    else:
        validation_error = "[CRITICAL] Sample capture file `real_tls_mail.pcap` could not be found."
elif uploaded_pcap is not None and active_source in (None, "upload"):
    raw_bytes = bytes(uploaded_pcap.getbuffer())
    safe_name = pcap_engine.sanitize_filename(uploaded_pcap.name)

    if len(raw_bytes) > pcap_engine.MAX_FILE_SIZE_BYTES:
        validation_error = (
            f"[CRITICAL] File `{safe_name}` exceeds the strict 10 MB maximum upload limit "
            f"({len(raw_bytes) / (1024 * 1024):.2f} MB)."
        )
    else:
        is_valid, validation_msg = pcap_engine.validate_pcap_bytes(raw_bytes, safe_name)
        if not is_valid:
            validation_error = f"[CRITICAL] Upload rejected for `{safe_name}`: {validation_msg}"
        else:
            _, safe_ext = os.path.splitext(safe_name.lower())
            suffix = safe_ext if safe_ext in pcap_engine.ALLOWED_EXTENSIONS else ".pcap"
            temp_pcap_path = None
            try:
                with tempfile.NamedTemporaryFile(delete=False, suffix=suffix) as tmp_file:
                    tmp_file.write(raw_bytes)
                    temp_pcap_path = tmp_file.name

                st.info(f"[PASS] Validated {validation_msg} (`{safe_name}`). Parsing TCP streams passively...")
                sessions = pcap_engine.analyze_pcap(temp_pcap_path)
            except Exception as exc:
                validation_error = f"[CRITICAL] Unable to process `{safe_name}`: {exc}"
            finally:
                if temp_pcap_path and os.path.exists(temp_pcap_path):
                    os.remove(temp_pcap_path)

if validation_error:
    st.error(validation_error)

if sessions is not None:
    st.subheader(f"Captured Session Findings ({len(sessions)} Streams Detected)")

    enriched_sessions = []
    feature_vectors = []

    for sess in sessions:
        cert_info = cert_analyzer.inspect_certificate(sess["cert_raw"]) if sess.get("cert_raw") else {}
        score, penalties = ai_engine.calculate_crypto_score(sess, cert_info)
        feature_vectors.append(ai_engine.build_feature_vector(sess, cert_info, score))
        enriched_sessions.append({
            "raw": sess,
            "cert_info": cert_info,
            "score": score,
            "penalties": penalties,
            "badge": ai_engine.get_status_badge(score),
        })

    anomaly_labels = list(ai_engine.detect_tls_anomalies(feature_vectors)) if feature_vectors else []
    anomaly_count = sum(1 for label in anomaly_labels if int(label) == -1)

    report_data = []
    for idx, entry in enumerate(enriched_sessions):
        sess = entry["raw"]
        cert_info = entry["cert_info"]
        score = entry["score"]
        penalties = entry["penalties"]
        badge = entry["badge"]
        ml_label = int(anomaly_labels[idx]) if idx < len(anomaly_labels) else 1
        ml_badge = "[WARNING] Anomaly (-1)" if ml_label == -1 else "[PASS] Normal (+1)"

        report_data.append({
            "session": idx + 1,
            "flow": f"{sess['client_ip']} -> {sess['server_ip']}",
            "protocol": sess["protocol"],
            "tls_version": sess["tls_version"] or "Plaintext",
            "has_starttls": sess["has_starttls"],
            "score": score,
            "status_badge": badge,
            "ml_status": ml_badge,
            "vulnerabilities": penalties,
        })

    if report_data:
        scores = [item["score"] for item in report_data]
        min_score = min(scores)
        avg_score = round(sum(scores) / len(scores), 1)
        overall_badge = ai_engine.get_status_badge(min_score)

        banner_msg = (
            f"{overall_badge} Overall Capture Posture — Lowest Score: {min_score}/100 | "
            f"Average Score: {avg_score}/100 | ML Outliers: {anomaly_count}/{len(report_data)}"
        )
        if overall_badge == "[PASS]":
            st.success(banner_msg)
        elif overall_badge == "[WARNING]":
            st.warning(banner_msg)
        else:
            st.error(banner_msg)
    else:
        min_score = 0
        avg_score = 0
        overall_badge = "[WARNING]"
        st.warning("[WARNING] No email (SMTP/IMAP/POP3) or TLS handshake streams were detected in this capture.")

    with st.expander("Screen-Reader Friendly Plain-Text Audit Summary", expanded=False):
        st.text(_build_screen_reader_summary(report_data, overall_badge, min_score, avg_score, anomaly_count))

    for idx, entry in enumerate(enriched_sessions):
        sess = entry["raw"]
        cert_info = entry["cert_info"]
        score = entry["score"]
        penalties = entry["penalties"]
        badge = entry["badge"]
        ml_status = report_data[idx]["ml_status"]

        with st.expander(
            f"{badge} Session #{idx+1}: {sess['client_ip']} -> {sess['server_ip']} "
            f"(Score: {score}/100 | ML: {ml_status})"
        ):
            col1, col2 = st.columns(2)
            with col1:
                st.write("**Status Badge:**", badge)
                st.write("**Protocol:**", sess["protocol"])
                st.write("**TLS Version:**", sess["tls_version"] or "Plaintext")
                st.write("**STARTTLS Used:**", sess["has_starttls"])
            with col2:
                st.write("**ML Anomaly Classification:**", ml_status)
                st.write("**Certificate Expired:**", cert_info.get("is_expired", "N/A"))
                st.write("**Key Length:**", cert_info.get("key_length", "N/A"))

            if penalties:
                st.error(f"{badge} Vulnerabilities Identified: {', '.join(penalties)}")
            else:
                st.success("[PASS] No cryptographic vulnerabilities identified in this stream.")

    st.markdown("---")
    st.subheader("AI Forensic Assistant")
    st.caption(
        "Ask role-specific security questions about this capture. Uses deterministic & Isolation Forest "
        "forensic reasoning by default, with optional Google Gemini enrichment when GEMINI_API_KEY is configured."
    )

    user_role = st.selectbox(
        "Select Your Role / Operational Context",
        options=["SOC Analyst", "Network Admin", "Developer"],
        help="Tailor the assistant's remediation steps and technical depth to your operational role.",
    )

    suggested_questions = [
        "Is this capture safe?",
        "How do I fix these vulnerabilities?",
        "Explain the ML anomaly score",
    ]
    q_cols = st.columns(len(suggested_questions))
    for col, q_text in zip(q_cols, suggested_questions):
        with col:
            st.button(
                q_text,
                key=f"suggested_q_{q_text}",
                on_click=_set_suggested_question,
                args=(q_text,),
                help=f"Ask the AI Forensic Assistant: '{q_text}'",
            )

    input_col, btn_col = st.columns([4, 1])
    with input_col:
        st.text_input(
            "Ask a forensic question about the analyzed capture",
            key="ai_question_input",
            placeholder="e.g., Is this capture safe? or How do I enforce TLS 1.2+ on SMTP?",
            on_change=_submit_typed_question,
            help="Type a custom security question regarding the parsed sessions, TLS handshakes, or ML anomaly score.",
        )
    with btn_col:
        st.button(
            "Ask Forensic Assistant",
            on_click=_submit_typed_question,
            help="Submit your question to generate role-tailored forensic guidance from the active capture.",
        )

    submitted_question = st.session_state.get("ai_submitted_question", "")
    if submitted_question:
        advice_sessions = [
            {
                **entry["raw"],
                "cert_info": entry["cert_info"],
                "score": entry["score"],
                "vulnerabilities": entry["penalties"],
            }
            for entry in enriched_sessions
        ]
        advice_response = ai_engine.generate_contextual_advice(
            advice_sessions,
            user_role,
            submitted_question,
            anomaly_labels=anomaly_labels,
        )
        st.markdown(advice_response)
    else:
        st.info("Click one of the suggested questions above or enter your own question to inspect tailored findings.")

    st.markdown("---")
    st.subheader("Export Forensic Audit Findings")

    col_json, col_pdf = st.columns(2)

    with col_json:
        json_bytes = json.dumps(report_data, indent=2).encode('utf-8')
        st.download_button(
            label="Download Report (JSON)",
            data=json_bytes,
            file_name="forensic_audit.json",
            mime="application/json",
            help="Download the full session findings, status badges, and ML classifications in JSON format.",
        )

    with col_pdf:
        pdf_bytes = generate_pdf_report(report_data)
        st.download_button(
            label="Download Report (PDF)",
            data=pdf_bytes,
            file_name="forensic_audit.pdf",
            mime="application/pdf",
            help="Download a formatted PDF forensic audit report suitable for compliance and incident tickets.",
        )
