import os
from sklearn.ensemble import IsolationForest
import cert_analyzer

WEAK_TLS_VERSIONS = {"0x0300", "0x0301", "0x0302", "SSL 3.0", "TLS 1.0", "TLS 1.1"}
WEAK_CIPHER_KEYWORDS = ("3DES", "RC4", "DES", "NULL", "EXPORT")


def get_status_badge(score: int) -> str:
    """Return an explicit WCAG-friendly text status badge for a numeric security score."""
    if score >= 80:
        return "[PASS]"
    if score >= 50:
        return "[WARNING]"
    return "[CRITICAL]"


def calculate_crypto_score(session, cert_info=None):
    """Evaluate cryptographic posture of a parsed email/TLS session and return (score, penalties)."""
    score = 100
    penalties = []
    cert_info = cert_info or {}

    tls_version = session.get("tls_version")

    # Check for unencrypted / missing TLS
    if not tls_version or tls_version == "Plaintext":
        score -= 50
        penalties.append("Unencrypted Stream (Missing TLS/SSL)")

    # Check for STARTTLS missing on cleartext ports
    if session.get("protocol") in ["SMTP", "IMAP", "POP3"] and not session.get("has_starttls") and not tls_version:
        score -= 20
        penalties.append("No STARTTLS Negotiation Command Detected")

    # Check for weak / obsolete TLS versions
    if tls_version in WEAK_TLS_VERSIONS:
        score -= 40
        penalties.append("Obsolete TLS Version (TLS 1.0/1.1)")

    # Check for weak ciphers
    cipher = str(session.get("cipher_suite") or "").upper()
    if any(weak in cipher for weak in WEAK_CIPHER_KEYWORDS):
        score -= 35
        penalties.append("Weak Cipher Suite Detected")

    # Certificate checks
    if cert_info and cert_info.get("is_expired"):
        score -= 30
        penalties.append("Expired X.509 Certificate")

    if cert_info and isinstance(cert_info.get("key_length"), int) and cert_info["key_length"] < 2048:
        score -= 20
        penalties.append("Weak Public Key Length (< 2048-bit)")

    return max(0, score), penalties


def _tls_version_to_float(tls_version) -> float:
    mapping = {
        "0x0304": 1.3,
        "TLS 1.3": 1.3,
        "0x0303": 1.2,
        "TLS 1.2": 1.2,
        "0x0302": 1.1,
        "TLS 1.1": 1.1,
        "0x0301": 1.0,
        "TLS 1.0": 1.0,
        "0x0300": 0.9,
        "SSL 3.0": 0.9,
    }
    return mapping.get(str(tls_version or ""), 0.0)


def build_feature_vector(session, cert_info=None, score=None) -> list[float]:
    """Convert a parsed session and certificate metadata into a numeric ML feature vector."""
    cert_info = cert_info or {}
    if score is None:
        score, _ = calculate_crypto_score(session, cert_info)

    tls_version = session.get("tls_version")
    is_encrypted = 0.0 if (not tls_version or tls_version == "Plaintext") else 1.0
    has_starttls = 1.0 if session.get("has_starttls") else 0.0
    tls_num = _tls_version_to_float(tls_version)
    cipher = str(session.get("cipher_suite") or "").upper()
    weak_cipher = 1.0 if any(weak in cipher for weak in WEAK_CIPHER_KEYWORDS) else 0.0
    cert_expired = 1.0 if cert_info.get("is_expired") else 0.0
    key_len = cert_info.get("key_length")
    key_len_val = float(key_len) if isinstance(key_len, int) else (2048.0 if is_encrypted else 0.0)

    return [
        is_encrypted,
        has_starttls,
        tls_num,
        weak_cipher,
        cert_expired,
        key_len_val,
        float(score),
    ]


def detect_tls_anomalies(features_matrix):
    """Run Isolation Forest unsupervised anomaly detection over session feature vectors."""
    if features_matrix is None or len(features_matrix) == 0:
        return []
    clf = IsolationForest(contamination=0.1, random_state=42)
    clf.fit(features_matrix)
    return clf.predict(features_matrix)


def _summarize_sessions(sessions, anomaly_labels=None) -> dict:
    """Inspect parsed sessions, crypto scores, certificates, and ML anomaly flags."""
    if not sessions:
        return {
            "total_sessions": 0,
            "avg_score": 0,
            "min_score": 0,
            "overall_badge": "[WARNING]",
            "findings": [],
            "plaintext_flows": [],
            "missing_starttls_flows": [],
            "weak_tls_flows": [],
            "weak_cipher_flows": [],
            "expired_cert_flows": [],
            "weak_key_flows": [],
            "anomalous_flows": [],
            "anomaly_labels": [],
            "protocols": [],
            "tls_versions": [],
        }

    findings = []
    feature_vectors = []
    plaintext_flows = []
    missing_starttls_flows = []
    weak_tls_flows = []
    weak_cipher_flows = []
    expired_cert_flows = []
    weak_key_flows = []
    protocols = set()
    tls_versions = set()

    for idx, sess in enumerate(sessions, start=1):
        cert_info = sess.get("cert_info")
        if cert_info is None:
            cert_info = cert_analyzer.inspect_certificate(sess["cert_raw"]) if sess.get("cert_raw") else {}

        if "score" in sess and "vulnerabilities" in sess:
            score = sess["score"]
            penalties = list(sess["vulnerabilities"])
        else:
            score, penalties = calculate_crypto_score(sess, cert_info)

        flow = sess.get("flow") or f"{sess.get('client_ip', 'Unknown')} -> {sess.get('server_ip', 'Unknown')}"
        protocol = sess.get("protocol", "Unknown")
        tls_ver = sess.get("tls_version") or "Plaintext"
        protocols.add(protocol)
        tls_versions.add(tls_ver)

        for p in penalties:
            if "Unencrypted Stream" in p:
                plaintext_flows.append(f"Session #{idx} ({flow})")
            elif "STARTTLS" in p:
                missing_starttls_flows.append(f"Session #{idx} ({flow})")
            elif "Obsolete TLS" in p:
                weak_tls_flows.append(f"Session #{idx} ({flow}, {tls_ver})")
            elif "Weak Cipher" in p:
                weak_cipher_flows.append(f"Session #{idx} ({flow}, {sess.get('cipher_suite')})")
            elif "Expired X.509" in p:
                expired_cert_flows.append(f"Session #{idx} ({flow})")
            elif "Weak Public Key" in p:
                weak_key_flows.append(f"Session #{idx} ({flow}, {cert_info.get('key_length')}-bit)")

        feature_vectors.append(build_feature_vector(sess, cert_info, score))
        findings.append({
            "session": idx,
            "flow": flow,
            "protocol": protocol,
            "tls_version": tls_ver,
            "score": score,
            "badge": get_status_badge(score),
            "penalties": penalties,
        })

    if anomaly_labels is None:
        anomaly_labels = list(detect_tls_anomalies(feature_vectors))
    else:
        anomaly_labels = list(anomaly_labels)

    anomalous_flows = [
        f"Session #{item['session']} ({item['flow']}, Score {item['score']}/100)"
        for item, label in zip(findings, anomaly_labels)
        if int(label) == -1
    ]

    scores = [f["score"] for f in findings]
    min_score = min(scores)
    avg_score = round(sum(scores) / len(scores), 1)
    overall_badge = get_status_badge(min_score)

    return {
        "total_sessions": len(findings),
        "avg_score": avg_score,
        "min_score": min_score,
        "overall_badge": overall_badge,
        "findings": findings,
        "plaintext_flows": plaintext_flows,
        "missing_starttls_flows": missing_starttls_flows,
        "weak_tls_flows": weak_tls_flows,
        "weak_cipher_flows": weak_cipher_flows,
        "expired_cert_flows": expired_cert_flows,
        "weak_key_flows": weak_key_flows,
        "anomalous_flows": anomalous_flows,
        "anomaly_labels": [int(x) for x in anomaly_labels],
        "protocols": sorted(protocols),
        "tls_versions": sorted(tls_versions),
    }


def _role_remediation_steps(summary: dict, user_role: str) -> list[str]:
    """Generate actionable remediation steps tailored to the user's operational role."""
    role = (user_role or "SOC Analyst").strip()
    steps = []

    has_plaintext = bool(summary["plaintext_flows"] or summary["missing_starttls_flows"])
    has_weak_tls = bool(summary["weak_tls_flows"])
    has_weak_cipher = bool(summary["weak_cipher_flows"])
    has_cert_issue = bool(summary["expired_cert_flows"] or summary["weak_key_flows"])
    has_anomalies = bool(summary["anomalous_flows"])

    if not any([has_plaintext, has_weak_tls, has_weak_cipher, has_cert_issue, has_anomalies]):
        if role == "Network Admin":
            return [
                "[PASS] Keep MTA-STS and DANE policies enforced across SMTP/IMAP/POP3 gateways.",
                "[PASS] Maintain TLS 1.2/1.3-only cipher profiles and monitor certificate expiry schedules.",
            ]
        if role == "Developer":
            return [
                "[PASS] Continue enforcing `ssl.create_default_context()` with `TLSVersion.TLSv1_2` minimum.",
                "[PASS] Keep automated certificate validation and pinning checks enabled in CI/CD.",
            ]
        return [
            "[PASS] No critical cryptographic weaknesses detected in the inspected capture.",
            "[PASS] Archive the JSON/PDF forensic report for compliance baselines and continue passive monitoring.",
        ]

    if role == "Network Admin":
        if has_plaintext:
            steps.append(
                "Enforce mandatory TLS on mail relays: set `smtpd_tls_security_level = encrypt` (Postfix) or require implicit TLS on ports 465 (SMTPS), 993 (IMAPS), and 995 (POP3S)."
            )
        if has_weak_tls or has_weak_cipher:
            steps.append(
                "Disable legacy protocols and weak ciphers at the gateway: configure `smtpd_tls_mandatory_protocols = !SSLv2, !SSLv3, !TLSv1, !TLSv1.1` and `ssl_min_protocol = TLSv1.2` in Dovecot, removing RC4/3DES/DES/NULL suites."
            )
        if has_cert_issue:
            steps.append(
                "Rotate expired or <2048-bit X.509 mail server certificates using RSA >=2048-bit or ECDSA P-256 keys and verify intermediate CA chains."
            )
        if has_anomalies:
            steps.append(
                f"Inspect network firewall logs for ML-flagged outlier flows: {', '.join(summary['anomalous_flows'])}."
            )
    elif role == "Developer":
        if has_plaintext:
            steps.append(
                "Upgrade mail client code from plain `smtplib.SMTP()` to `smtplib.SMTP_SSL(..., context=ctx)` or explicitly call `.starttls(context=ctx)` and fail closed if STARTTLS is unavailable."
            )
        if has_weak_tls or has_weak_cipher:
            steps.append(
                "Pin modern TLS in application SSL contexts (`ctx = ssl.create_default_context(); ctx.minimum_version = ssl.TLSVersion.TLSv1_2`) and remove custom legacy cipher strings."
            )
        if has_cert_issue:
            steps.append(
                "Re-enable strict hostname and certificate expiration verification (`ctx.check_hostname = True`, `ctx.verify_mode = ssl.CERT_REQUIRED`) and automate renewal with ACME/Certbot."
            )
        if has_anomalies:
            steps.append(
                f"Add structured telemetry and unit tests covering anomalous session states: {', '.join(summary['anomalous_flows'])}."
            )
    else:  # SOC Analyst (default)
        if has_plaintext:
            steps.append(
                "Escalate cleartext email exposure: plaintext SMTP/IMAP/POP3 streams can leak credentials and message bodies; rotate potentially exposed mailbox credentials."
            )
        if has_weak_tls or has_weak_cipher:
            steps.append(
                "Assess MITM/downgrade risk on deprecated TLS 1.0/1.1 or weak cipher flows; correlate source/destination IPs in SIEM logs for downgrade attacks."
            )
        if has_cert_issue:
            steps.append(
                "Verify whether expired or weak-key certificates belong to internal misconfigurations or rogue/spoofed mail endpoints."
            )
        if has_anomalies:
            steps.append(
                f"Prioritize triage on ML Isolation Forest outlier streams ({', '.join(summary['anomalous_flows'])}) and export the forensic JSON/PDF evidence."
            )

    return steps


def _deterministic_contextual_advice(summary: dict, user_role: str, user_question: str) -> str:
    """Build context-aware deterministic forensic advice from actual capture telemetry."""
    if summary["total_sessions"] == 0:
        return (
            "[WARNING] No email or TLS sessions were detected in the current capture. "
            "Load `real_tls_mail.pcap` or upload a `.pcap`/`.pcapng` file containing SMTP, IMAP, POP3, or TLS traffic first."
        )

    role = (user_role or "SOC Analyst").strip()
    q = (user_question or "").strip()
    q_lower = q.lower()

    badge = summary["overall_badge"]
    header = (
        f"**{badge} Forensic Context ({role})** — Inspected **{summary['total_sessions']}** stream(s) "
        f"| Protocols: `{', '.join(summary['protocols'])}` "
        f"| TLS Versions: `{', '.join(summary['tls_versions'])}` "
        f"| Avg Score: **{summary['avg_score']}/100**, Min Score: **{summary['min_score']}/100**\n"
    )

    issue_lines = []
    if summary["plaintext_flows"]:
        issue_lines.append(f"- **[CRITICAL] Unencrypted / Plaintext Streams ({len(summary['plaintext_flows'])}):** {', '.join(summary['plaintext_flows'])}")
    if summary["missing_starttls_flows"]:
        issue_lines.append(f"- **[CRITICAL] Missing STARTTLS ({len(summary['missing_starttls_flows'])}):** {', '.join(summary['missing_starttls_flows'])}")
    if summary["weak_tls_flows"]:
        issue_lines.append(f"- **[WARNING] Obsolete TLS 1.0/1.1 ({len(summary['weak_tls_flows'])}):** {', '.join(summary['weak_tls_flows'])}")
    if summary["weak_cipher_flows"]:
        issue_lines.append(f"- **[WARNING] Weak Cipher Suites ({len(summary['weak_cipher_flows'])}):** {', '.join(summary['weak_cipher_flows'])}")
    if summary["expired_cert_flows"]:
        issue_lines.append(f"- **[WARNING] Expired Certificates ({len(summary['expired_cert_flows'])}):** {', '.join(summary['expired_cert_flows'])}")
    if summary["weak_key_flows"]:
        issue_lines.append(f"- **[WARNING] Weak Public Keys <2048-bit ({len(summary['weak_key_flows'])}):** {', '.join(summary['weak_key_flows'])}")

    if not issue_lines:
        issue_lines.append("- **[PASS] Cryptographic Posture:** All inspected streams use modern encrypted transport with no detected cipher, protocol, or certificate penalties.")

    remediation = _role_remediation_steps(summary, role)
    remediation_block = "\n".join(f"{i}. {step}" for i, step in enumerate(remediation, start=1))

    # Tailor focus to the specific question asked
    if any(kw in q_lower for kw in ("ml", "anomal", "isolation", "forest", "outlier")):
        anomaly_count = len(summary["anomalous_flows"])
        normal_count = summary["total_sessions"] - anomaly_count
        ml_badge = "[WARNING]" if anomaly_count > 0 else "[PASS]"
        ml_detail = (
            f"Flagged outliers: {', '.join(summary['anomalous_flows'])}."
            if anomaly_count > 0
            else "All streams clustered within normal baseline behavior (`prediction = 1`)."
        )
        return (
            f"{header}\n"
            f"**{ml_badge} Isolation Forest Anomaly Analysis:**\n"
            f"- Model: `IsolationForest(contamination=0.1, random_state=42)` evaluated 7 features per session "
            f"(encryption presence, STARTTLS flag, TLS version, weak cipher indicator, certificate expiration, key length, and crypto score).\n"
            f"- Results: **{normal_count}** normal stream(s) (`+1`) and **{anomaly_count}** statistical outlier(s) (`-1`).\n"
            f"- {ml_detail}\n\n"
            f"**Recommended Next Steps ({role}):**\n{remediation_block}"
        )

    if any(kw in q_lower for kw in ("fix", "remediat", "mitigat", "patch", "resolve", "vulnerabilit", "how")):
        return (
            f"{header}\n"
            f"**Detected Findings:**\n" + "\n".join(issue_lines) + "\n\n"
            f"**Tailored Remediation Steps for {role}:**\n{remediation_block}"
        )

    if any(kw in q_lower for kw in ("safe", "risk", "secure", "verdict", "ok", "trust")):
        if badge == "[PASS]":
            verdict_text = (
                f"**{badge} Capture Assessment:** Yes — based on passive inspection, all {summary['total_sessions']} "
                f"stream(s) achieved strong security scores (>=80/100) with no detected plaintext, legacy TLS, or weak-cipher indicators."
            )
        elif badge == "[WARNING]":
            verdict_text = (
                f"**{badge} Capture Assessment:** Moderate risk — no completely unencrypted payload was flagged below 50, "
                f"but at least one stream exhibits cryptographic or anomaly warnings (lowest score: {summary['min_score']}/100)."
            )
        else:
            verdict_text = (
                f"**{badge} Capture Assessment:** Not safe — critical exposure detected (lowest score: {summary['min_score']}/100). "
                f"Cleartext or severely weakened mail traffic puts credentials and message contents at risk."
            )
        return (
            f"{header}\n{verdict_text}\n\n"
            f"**Evidence Summary:**\n" + "\n".join(issue_lines) + "\n\n"
            f"**Priority Actions ({role}):**\n{remediation_block}"
        )

    # General contextual response for custom questions
    anomaly_summary = (
        f"{len(summary['anomalous_flows'])} ML outlier(s) ({', '.join(summary['anomalous_flows'])})"
        if summary["anomalous_flows"]
        else "0 ML outliers detected"
    )
    return (
        f"{header}\n"
        f"**Response to:** _{q or 'Capture Overview'}_\n"
        f"- **ML Anomaly Check:** {anomaly_summary}\n"
        + "\n".join(issue_lines)
        + f"\n\n**Role-Specific Guidance ({role}):**\n{remediation_block}"
    )


def generate_contextual_advice(sessions, user_role: str, user_question: str, anomaly_labels=None) -> str:
    """
    Generate dynamic, context-aware forensic advice from parsed PCAP sessions.

    Uses Google Gemini (`google-genai`) when GEMINI_API_KEY is configured, and falls back
    seamlessly to deterministic + Isolation Forest contextual reasoning when offline or unconfigured.
    """
    summary = _summarize_sessions(sessions, anomaly_labels=anomaly_labels)
    api_key = os.environ.get("GEMINI_API_KEY", "").strip()

    if api_key and summary["total_sessions"] > 0:
        try:
            from google import genai

            client = genai.Client(api_key=api_key)
            prompt = (
                "You are SecureMailScope's passive email/TLS forensic assistant.\n"
                f"User Role: {user_role}\n"
                f"User Question: {user_question}\n"
                f"Parsed Session Telemetry Summary: {summary}\n"
                "Provide a concise, accurate, role-tailored answer grounded strictly in the telemetry above. "
                "Start with an explicit status badge: [PASS], [WARNING], or [CRITICAL]."
            )
            response = client.models.generate_content(
                model="gemini-2.5-flash",
                contents=prompt,
            )
            text = getattr(response, "text", None)
            if text and text.strip():
                return text.strip()
        except Exception:
            pass

    return _deterministic_contextual_advice(summary, user_role, user_question)
