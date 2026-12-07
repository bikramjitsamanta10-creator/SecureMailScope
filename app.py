import os
import sys
import io
import json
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
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, HRFlowable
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
    cell_vuln = ParagraphStyle('CV', parent=styles['Normal'], fontName='Helvetica', fontSize=8, leading=10, textColor=colors.HexColor("#DC2626"))

    # Title Section
    story.append(Paragraph("SecureMailScope Forensic Audit Report", title_style))
    story.append(Paragraph("<b>Analysis Type:</b> Passive Email Traffic Forensic & Cryptographic Audit | <b>Scope:</b> Offline PCAP Evaluation", subtitle_style))
    story.append(HRFlowable(width="100%", thickness=1, color=colors.HexColor("#CBD5E1"), spaceAfter=12))

    # Table Data Construction
    headers = ["Session", "Flow / Stream", "Protocol", "TLS Version", "Score", "Vulnerabilities Identified"]
    table_data = [[Paragraph(h, cell_header) for h in headers]]

    for item in report_data:
        vulns_formatted = "<br/>".join([f"• {v}" for v in item["vulnerabilities"]]) if item["vulnerabilities"] else "None (Secure)"
        table_data.append([
            Paragraph(str(item["session"]), cell_body_bold),
            Paragraph(item["flow"], cell_body),
            Paragraph(item["protocol"], cell_body),
            Paragraph(item["tls_version"], cell_body),
            Paragraph(f"{item['score']}/100", cell_body_bold),
            Paragraph(vulns_formatted, cell_vuln)
        ])

    # Build Table
    pdf_table = Table(table_data, colWidths=[45, 130, 55, 65, 55, 190], repeatRows=1)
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


# Streamlit Interface Configuration
st.set_page_config(page_title="SecureMailScope", layout="wide")
st.title("SecureMailScope: Passive Email Traffic Forensic Framework")

sample_pcap_path = os.path.join(PROJECT_ROOT, "real_tls_mail.pcap")

st.button(
    "Load Sample Capture (real_tls_mail.pcap)",
    type="primary",
    on_click=_activate_sample_pcap,
)

uploaded_pcap = st.file_uploader(
    "Upload Network Capture (.pcap / .pcapng)",
    type=["pcap", "pcapng"],
    on_change=_activate_uploaded_pcap,
)

active_source = st.session_state.get("active_pcap_source")
pcap_to_analyze = None
temp_pcap_path = None

if active_source == "sample":
    if os.path.exists(sample_pcap_path):
        pcap_to_analyze = sample_pcap_path
    else:
        st.error("Sample capture file `real_tls_mail.pcap` could not be found.")
elif uploaded_pcap is not None and active_source in (None, "upload"):
    suffix = os.path.splitext(uploaded_pcap.name)[1] or ".pcap"
    with tempfile.NamedTemporaryFile(delete=False, suffix=suffix) as tmp_file:
        tmp_file.write(uploaded_pcap.getbuffer())
        temp_pcap_path = tmp_file.name
    pcap_to_analyze = temp_pcap_path

if pcap_to_analyze:
    try:
        st.info("Parsing TCP streams and reconstructing TLS handshakes passively...")
        sessions = pcap_engine.analyze_pcap(pcap_to_analyze)
    finally:
        if temp_pcap_path and os.path.exists(temp_pcap_path):
            os.remove(temp_pcap_path)

    st.subheader(f"Captured Session Findings ({len(sessions)} Streams Detected)")

    report_data = []

    for idx, sess in enumerate(sessions):
        cert_info = cert_analyzer.inspect_certificate(sess["cert_raw"]) if sess["cert_raw"] else {}
        score, penalties = ai_engine.calculate_crypto_score(sess, cert_info)

        report_data.append({
            "session": idx + 1,
            "flow": f"{sess['client_ip']} -> {sess['server_ip']}",
            "protocol": sess["protocol"],
            "tls_version": sess["tls_version"] or "Plaintext",
            "score": score,
            "vulnerabilities": penalties
        })

        with st.expander(f"Session #{idx+1}: {sess['client_ip']} -> {sess['server_ip']} (Score: {score}/100)"):
            col1, col2 = st.columns(2)
            with col1:
                st.write("**Protocol:**", sess["protocol"])
                st.write("**TLS Version:**", sess["tls_version"] or "Plaintext")
                st.write("**STARTTLS Used:**", sess["has_starttls"])
            with col2:
                st.write("**Certificate Expired:**", cert_info.get("is_expired", "N/A"))
                st.write("**Key Length:**", cert_info.get("key_length", "N/A"))
            
            if penalties:
                st.error(f"Vulnerabilities Identified: {', '.join(penalties)}")

    st.markdown("---")
    st.subheader("Export Forensic Audit Findings")

    col_json, col_pdf = st.columns(2)

    with col_json:
        json_bytes = json.dumps(report_data, indent=2).encode('utf-8')
        st.download_button(
            label="Download Report (JSON)",
            data=json_bytes,
            file_name="forensic_audit.json",
            mime="application/json"
        )

    with col_pdf:
        pdf_bytes = generate_pdf_report(report_data)
        st.download_button(
            label="Download Report (PDF)",
            data=pdf_bytes,
            file_name="forensic_audit.pdf",
            mime="application/pdf"
        )