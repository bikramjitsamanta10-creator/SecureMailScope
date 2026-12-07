import os
import sys
import tempfile

import pytest

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

import ai_engine
import pcap_engine


# ---------------------------------------------------------------------------
# 1. calculate_crypto_score tests
# ---------------------------------------------------------------------------

def test_crypto_score_valid_tls_12_and_13():
    valid_cert = {"is_expired": False, "key_length": 2048}

    sess_12 = {
        "protocol": "TLS",
        "has_starttls": False,
        "tls_version": "0x0303",
        "cipher_suite": "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
    }
    score_12, penalties_12 = ai_engine.calculate_crypto_score(sess_12, valid_cert)
    assert score_12 == 100
    assert penalties_12 == []

    sess_13 = {
        "protocol": "TLS",
        "has_starttls": True,
        "tls_version": "TLS 1.3",
        "cipher_suite": "TLS_AES_256_GCM_SHA384",
    }
    score_13, penalties_13 = ai_engine.calculate_crypto_score(sess_13, {"is_expired": False, "key_length": 4096})
    assert score_13 == 100
    assert penalties_13 == []


def test_crypto_score_plaintext_and_missing_starttls():
    # Plaintext SMTP without STARTTLS -> -50 (unencrypted) -20 (no STARTTLS) = 30
    sess = {
        "protocol": "SMTP",
        "has_starttls": False,
        "tls_version": None,
        "cipher_suite": None,
    }
    score, penalties = ai_engine.calculate_crypto_score(sess, {})
    assert score == 30
    assert "Unencrypted Stream (Missing TLS/SSL)" in penalties
    assert "No STARTTLS Negotiation Command Detected" in penalties


def test_crypto_score_plaintext_with_starttls_command():
    # Cleartext packet that has STARTTLS command but no TLS version yet -> -50
    sess = {
        "protocol": "IMAP",
        "has_starttls": True,
        "tls_version": "Plaintext",
        "cipher_suite": None,
    }
    score, penalties = ai_engine.calculate_crypto_score(sess, {})
    assert score == 50
    assert "Unencrypted Stream (Missing TLS/SSL)" in penalties
    assert "No STARTTLS Negotiation Command Detected" not in penalties


@pytest.mark.parametrize("tls_ver", ["0x0301", "0x0302", "TLS 1.0", "TLS 1.1"])
def test_crypto_score_obsolete_tls_versions(tls_ver):
    sess = {
        "protocol": "TLS",
        "has_starttls": False,
        "tls_version": tls_ver,
        "cipher_suite": "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
    }
    score, penalties = ai_engine.calculate_crypto_score(sess, {"is_expired": False, "key_length": 2048})
    assert score == 60
    assert "Obsolete TLS Version (TLS 1.0/1.1)" in penalties


@pytest.mark.parametrize("cipher", ["TLS_RSA_WITH_RC4_128_SHA", "TLS_RSA_WITH_3DES_EDE_CBC_SHA", "NULL-MD5", "EXP-DES-CBC-SHA"])
def test_crypto_score_weak_ciphers(cipher):
    sess = {
        "protocol": "TLS",
        "has_starttls": False,
        "tls_version": "0x0303",
        "cipher_suite": cipher,
    }
    score, penalties = ai_engine.calculate_crypto_score(sess, {"is_expired": False, "key_length": 2048})
    assert score == 65
    assert "Weak Cipher Suite Detected" in penalties


def test_crypto_score_expired_cert_and_weak_key_length():
    sess = {
        "protocol": "TLS",
        "has_starttls": False,
        "tls_version": "0x0303",
        "cipher_suite": "TLS_AES_128_GCM_SHA256",
    }
    score_expired, penalties_expired = ai_engine.calculate_crypto_score(
        sess, {"is_expired": True, "key_length": 2048}
    )
    assert score_expired == 70
    assert "Expired X.509 Certificate" in penalties_expired

    score_weak_key, penalties_weak_key = ai_engine.calculate_crypto_score(
        sess, {"is_expired": False, "key_length": 1024}
    )
    assert score_weak_key == 80
    assert "Weak Public Key Length (< 2048-bit)" in penalties_weak_key

    # Combined penalties floor at 0
    worst_sess = {
        "protocol": "SMTP",
        "has_starttls": False,
        "tls_version": None,
        "cipher_suite": "RC4-SHA",
    }
    worst_score, _ = ai_engine.calculate_crypto_score(worst_sess, {"is_expired": True, "key_length": 1024})
    assert worst_score == 0


# ---------------------------------------------------------------------------
# 2. detect_tls_anomalies tests
# ---------------------------------------------------------------------------

def test_detect_tls_anomalies_normal_vs_outlier():
    normal_vec = [1.0, 0.0, 1.2, 0.0, 0.0, 2048.0, 100.0]
    outlier_vec = [0.0, 0.0, 0.0, 1.0, 1.0, 512.0, 0.0]

    # 9 identical normal TLS 1.2 sessions + 1 severe outlier
    features = [normal_vec] * 9 + [outlier_vec]
    preds = list(ai_engine.detect_tls_anomalies(features))

    assert len(preds) == 10
    assert preds[-1] == -1
    assert all(p == 1 for p in preds[:-1])


def test_detect_tls_anomalies_empty_input():
    assert list(ai_engine.detect_tls_anomalies([])) == []


# ---------------------------------------------------------------------------
# 3. generate_contextual_advice tests
# ---------------------------------------------------------------------------

def test_generate_contextual_advice_roles_and_questions(monkeypatch):
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)

    vulnerable_sessions = [
        {
            "client_ip": "10.0.0.10",
            "server_ip": "10.0.0.25",
            "protocol": "SMTP",
            "has_starttls": False,
            "tls_version": None,
            "cipher_suite": None,
            "cert_raw": None,
        },
        {
            "client_ip": "10.0.0.11",
            "server_ip": "10.0.0.25",
            "protocol": "TLS",
            "has_starttls": True,
            "tls_version": "0x0301",
            "cipher_suite": "TLS_RSA_WITH_RC4_128_SHA",
            "cert_raw": None,
        },
    ]

    soc_safe = ai_engine.generate_contextual_advice(vulnerable_sessions, "SOC Analyst", "Is this capture safe?")
    assert "[CRITICAL]" in soc_safe
    assert "10.0.0.10 -> 10.0.0.25" in soc_safe

    admin_fix = ai_engine.generate_contextual_advice(vulnerable_sessions, "Network Admin", "How do I fix these vulnerabilities?")
    assert "Postfix" in admin_fix or "Dovecot" in admin_fix
    assert "TLSv1.2" in admin_fix

    dev_ml = ai_engine.generate_contextual_advice(vulnerable_sessions, "Developer", "Explain the ML anomaly score")
    assert "IsolationForest" in dev_ml
    assert "Developer" in dev_ml


def test_generate_contextual_advice_safe_capture(monkeypatch):
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)

    safe_sessions = [
        {
            "client_ip": "192.168.1.50",
            "server_ip": "192.168.1.1",
            "protocol": "TLS",
            "has_starttls": False,
            "tls_version": "0x0303",
            "cipher_suite": "TLS_AES_256_GCM_SHA384",
            "cert_raw": None,
        }
    ]
    advice = ai_engine.generate_contextual_advice(safe_sessions, "SOC Analyst", "Is this capture safe?")
    assert "[PASS]" in advice


def test_generate_contextual_advice_empty_sessions(monkeypatch):
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    advice = ai_engine.generate_contextual_advice([], "SOC Analyst", "Is this capture safe?")
    assert "[WARNING]" in advice


# ---------------------------------------------------------------------------
# 4. Security hardening: magic bytes, size limit, filename sanitization
# ---------------------------------------------------------------------------

@pytest.mark.parametrize(
    "magic",
    [
        b"\xd4\xc3\xb2\xa1",
        b"\xa1\xb2\xc3\xd4",
        b"\x4d\x3c\xb2\xa1",
        b"\xa1\xb2\x3c\x4d",
        b"\x0a\x0d\x0d\x0a",
    ],
)
def test_validate_pcap_magic_bytes_accepts_valid_headers(magic):
    payload = magic + b"\x00" * 20
    ext = ".pcapng" if magic == b"\x0a\x0d\x0d\x0a" else ".pcap"
    ok, msg = pcap_engine.validate_pcap_bytes(payload, f"capture{ext}")
    assert ok is True
    assert msg


@pytest.mark.parametrize(
    "bad_data,filename",
    [
        (b"", "empty.pcap"),
        (b"\xd4\xc3", "short.pcap"),
        (b"%PDF-1.7\n...", "malicious.pcap"),
        (b"MZ\x90\x00\x03\x00", "trojan.pcapng"),
        (b"\xd4\xc3\xb2\xa1" + b"\x00" * 20, "bad_ext.exe"),
    ],
)
def test_validate_pcap_bytes_rejects_invalid_headers_and_extensions(bad_data, filename):
    ok, _ = pcap_engine.validate_pcap_bytes(bad_data, filename)
    assert ok is False


def test_validate_pcap_bytes_rejects_over_10mb():
    oversized = b"\xd4\xc3\xb2\xa1" + b"\x00" * (pcap_engine.MAX_FILE_SIZE_BYTES + 1)
    ok, msg = pcap_engine.validate_pcap_bytes(oversized, "huge.pcap")
    assert ok is False
    assert "10 MB" in msg


def test_sanitize_filename_strips_traversal_and_special_chars():
    assert pcap_engine.sanitize_filename("../../etc/passwd.pcap") == "passwd.pcap"
    assert pcap_engine.sanitize_filename(r"..\..\evil;rm -rf.pcapng") == "evil_rm_-rf.pcapng"
    assert pcap_engine.sanitize_filename("...") == "capture.pcap"


def test_analyze_pcap_rejects_invalid_magic_file():
    with tempfile.NamedTemporaryFile(delete=False, suffix=".pcap") as tmp:
        tmp.write(b"NOT_A_PCAP_FILE_HEADER")
        tmp_path = tmp.name
    try:
        with pytest.raises(ValueError, match="magic bytes"):
            pcap_engine.analyze_pcap(tmp_path)
    finally:
        if os.path.exists(tmp_path):
            os.remove(tmp_path)


# ---------------------------------------------------------------------------
# 5. Integration test: parsing real_tls_mail.pcap
# ---------------------------------------------------------------------------

def test_parse_real_tls_mail_pcap_end_to_end():
    sample_path = os.path.join(PROJECT_ROOT, "real_tls_mail.pcap")
    assert os.path.exists(sample_path)

    sessions = pcap_engine.analyze_pcap(sample_path)
    assert len(sessions) >= 1

    first = sessions[0]
    assert first["client_ip"] == "192.168.1.50"
    assert first["server_ip"] == "192.168.1.1"
    assert first["tls_version"] == "0x0303"

    score, penalties = ai_engine.calculate_crypto_score(first, {})
    assert score == 100
    assert penalties == []

    advice = ai_engine.generate_contextual_advice(sessions, "SOC Analyst", "Is this capture safe?")
    assert "[PASS]" in advice
