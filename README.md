# SecureMailScope 🔍

> **AI-Powered Email & TLS Traffic Forensic Analysis Framework**

> 🚀 **Live Demo:** [Launch SecureMailScope on Streamlit Cloud](https://securemailscope.streamlit.app/)

SecureMailScope is an open-source passive network forensics and anomaly detection framework built to audit email protocol traffic (`SMTP`, `IMAP`, `POP3`) and encrypted `TLS/SSL` handshakes without active probing or decrypting private payloads.

---

## 🎯 Chosen Vertical

**Societal Benefit (`[Sample] Societal Benefit`) — AI-Assisted Cybersecurity & Network Forensics**

SecureMailScope solves for societal and organizational benefit by acting as a universal bridge between human intent and complex network telemetry—protecting hospitals, educational institutions, NGOs, and everyday users from email credential theft and interception. It converts raw, unstructured `.pcap` packet captures into structured, verified defensive actions through passive stream dissection, deterministic cryptographic scoring, unsupervised Isolation Forest ML, and context-aware AI remediation guidance.

---

## 🧠 Approach and Logic

1. **Passive Cryptographic Auditing (`calculate_crypto_score`):**
   - Evaluates each extracted email/TLS session starting from a baseline score of `100/100`.
   - Applies transparent, deterministic penalties for:
     - Unencrypted / plaintext traffic (`-50`)
     - Missing `STARTTLS` negotiation on cleartext `SMTP`/`IMAP`/`POP3` (`-20`)
     - Obsolete protocols (`SSL 3.0`, `TLS 1.0`, `TLS 1.1` / `0x0300`–`0x0302`) (`-40`)
     - Weak cipher suites (`3DES`, `RC4`, `DES`, `NULL`, `EXPORT`) (`-35`)
     - Expired X.509 certificates (`-30`) and weak `< 2048-bit` public keys (`-20`)
2. **Unsupervised ML Anomaly Detection (`detect_tls_anomalies`):**
   - Builds a 7-dimensional feature vector per stream (encryption status, `STARTTLS` flag, numeric TLS version, weak cipher indicator, certificate expiry, public key length, and cryptographic score).
   - Fits Scikit-learn's `IsolationForest(contamination=0.1, random_state=42)` to flag statistical outliers (`-1`) versus normal baselines (`+1`).
3. **Context-Aware AI Forensic Assistant (`generate_contextual_advice`):**
   - Tailors findings and actionable remediation steps to the user's selected role (**SOC Analyst**, **Network Admin**, or **Developer**) and question.
   - Supports optional Google Gemini enrichment via `GEMINI_API_KEY` (`google-genai`) and falls back seamlessly to deterministic + ML forensic reasoning when offline or unconfigured.

---

## ⚙️ How the Solution Works

```text
PCAP / PCAPNG Upload or One-Click Sample (real_tls_mail.pcap)
        │
        ▼
Security Validation (<= 10 MB, Magic Bytes, Filename Sanitization, Tempfile Cleanup)
        │
        ▼
Passive Packet Engine (PyShark / tshark with Scapy fallback)
        │
        ├──► X.509 Certificate Inspector (cert_analyzer.py)
        ├──► Cryptographic Scoring & Isolation Forest ML (ai_engine.py)
        ├──► Role-Aware AI Forensic Assistant (SOC / Admin / Developer)
        └──► Accessible Dashboard + Plain-Text Summary + JSON & PDF Exports
```

1. **Input:** Users click **Load Sample Capture (`real_tls_mail.pcap`)** for instant one-click evaluation or upload their own `.pcap`/`.pcapng` capture.
2. **Validation & Parsing:** `pcap_engine.py` validates file size, extension, and magic bytes, then extracts `SMTP`, `IMAP`, `POP3`, and `TLS` handshake metadata.
3. **Audit & Export:** `app.py` pairs every score with explicit text status badges (`[PASS]`, `[WARNING]`, `[CRITICAL]`), renders a screen-reader plain-text summary, answers contextual questions in the AI Forensic Assistant, and exports JSON and ReportLab PDF reports.

---

## 📌 Assumptions Made

- **Passive Metadata Scope:** Analysis relies on cleartext email protocol commands (`EHLO`, `STARTTLS`, `STLS`) and unencrypted TLS handshake metadata (protocol version, cipher suite, X.509 certificate); encrypted application payloads are never decrypted.
- **No Server Private Keys Stored:** The framework never requires or stores server private keys (`*.pem` is gitignored and no private key files are bundled).
- **Single-Capture Session Context:** Anomaly detection (`IsolationForest`) evaluates statistical outliers across the streams within the active capture file.
- **Optional LLM Key:** Live deployments function completely offline/keyless using deterministic + ML forensic reasoning; `GEMINI_API_KEY` is strictly optional.

---

## 🔒 Security Controls

- **Strict 10 MB Upload Limit:** Rejects oversized captures (`MAX_FILE_SIZE_BYTES = 10 * 1024 * 1024`) prior to disk writes or packet parsing.
- **Magic-Byte File Verification:** Validates the first 4 bytes against standard PCAP/PCAPNG headers (`\xd4\xc3\xb2\xa1`, `\xa1\xb2\xc3\xd4`, `\x4d\x3c\xb2\xa1`, `\xa1\xb2\x3c\x4d`, `\x0a\x0d\x0d\x0a`) to block spoofed extensions.
- **Filename Sanitization:** Strips directory traversal paths via `os.path.basename` and filters unsafe characters with regex before creating temporary files.
- **Ephemeral Temp Files:** Uses `tempfile.NamedTemporaryFile` inside `try ... finally` blocks so uploaded captures are always removed after analysis.
- **Zero Secrets in Repo:** Private key patterns (`*.pem`) and temporary captures (`temp_capture.pcap`) are excluded via `.gitignore`.

---

## ♿ Accessibility Features

- **WCAG AA High-Contrast Theme:** Configured in `.streamlit/config.toml` (`#0F172A` text on `#FFFFFF`/`#F1F5F9` backgrounds, `#1D4ED8` primary buttons).
- **Color-Independent Status Badges:** Every security score, banner, session expander, and exported report pairs color cues with explicit text badges (`[PASS]`, `[WARNING]`, `[CRITICAL]`).
- **Descriptive Labels & Tooltips:** Every button, uploader, selectbox, text input, and download action includes clear `help="..."` descriptions.
- **Screen-Reader Summary:** Includes a dedicated **Screen-Reader Friendly Plain-Text Audit Summary** expander rendering structured plain text.

---

## 🚀 Local Setup

### Prerequisites
- Python 3.10+
- [Wireshark / `tshark`](https://www.wireshark.org/) installed in your system `PATH` (optional locally thanks to Scapy fallback; installed automatically on Streamlit Cloud via `packages.txt`).

### Installation & Running

```bash
# 1. Clone the repository
git clone <your-repository-url>
cd SecureMailScope

# 2. (Optional) Create and activate a virtual environment
python -m venv venv
# Windows: venv\Scripts\activate
# macOS/Linux: source venv/bin/activate

# 3. Install dependencies
pip install -r requirements.txt

# 4. Run the Streamlit app
streamlit run app.py
```

---

## 🧪 Running Automated Tests (`pytest`)

Unit and integration tests live in `tests/test_securemailscope.py` and run automatically via GitHub Actions (`.github/workflows/tests.yml`) on every push.

Run the full test suite locally:

```bash
pytest -v
```

---

## 🏗️ Project Architecture

```text
SecureMailScope/
├── .github/workflows/tests.yml   # GitHub Actions pytest CI workflow
├── .streamlit/config.toml        # WCAG AA high-contrast Streamlit theme
├── tests/
│   └── test_securemailscope.py   # Pytest unit & integration suite
├── app.py                        # Main Streamlit dashboard & AI Assistant UI
├── pcap_engine.py                # Hardened PCAP validation & stream parser
├── ai_engine.py                  # Crypto scoring, Isolation Forest ML & AI advice
├── cert_analyzer.py              # X.509 certificate inspector
├── real_tls_mail.pcap            # Bundled sample capture for one-click testing
├── packages.txt                  # System packages for Streamlit Cloud (tshark)
├── requirements.txt              # Safe bounded Python dependencies + pytest
└── README.md                     # Documentation
```
