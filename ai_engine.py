from sklearn.ensemble import IsolationForest

def calculate_crypto_score(session, cert_info):
    score = 100
    penalties = []

    # Check for unencrypted / missing TLS
    if not session.get("tls_version") or session.get("tls_version") == "Plaintext":
        score -= 50
        penalties.append("Unencrypted Stream (Missing TLS/SSL)")

    # Check for STARTTLS missing on cleartext ports
    if session.get("protocol") in ["SMTP", "IMAP", "POP3"] and not session.get("has_starttls") and not session.get("tls_version"):
        score -= 20
        penalties.append("No STARTTLS Negotiation Command Detected")

    # Check for weak / obsolete TLS versions
    if session.get("tls_version") in ["0x0301", "0x0302", "TLS 1.0", "TLS 1.1"]:
        score -= 40
        penalties.append("Obsolete TLS Version (TLS 1.0/1.1)")

    # Check for weak ciphers
    cipher = str(session.get("cipher_suite", "")).upper()
    if any(weak in cipher for weak in ["3DES", "RC4", "DES", "NULL", "EXPORT"]):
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

def detect_tls_anomalies(features_matrix):
    clf = IsolationForest(contamination=0.1, random_state=42)
    clf.fit(features_matrix)
    return clf.predict(features_matrix)