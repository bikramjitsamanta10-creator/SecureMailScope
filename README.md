# SecureMailScope 🔍

> **AI-Powered Email & TLS Traffic Forensic Analysis Framework**

> 🚀 **Live Demo:** [Launch SecureMailScope Live App](https://securemailscope.streamlit.app/)

SecureMailScope is an open-source network forensics and anomaly detection tool designed to analyze email protocol traffic (`SMTP`, `IMAP`, `POP3`) and inspect encrypted `TLS/SSL` handshakes. By combining low-level packet parsing with machine learning models, it helps security analysts detect suspicious encrypted communication patterns, untrusted certificate authorities, and legacy protocol usage.

---

## 🛠️ Key Features

- **PCAP Packet Engine:** Dissects raw `.pcap` / `.pcapng` files using PyShark (`tshark`) to reconstruct network streams and extract handshake properties.
- **AI Anomaly Detection:** Implements Scikit-learn unsupervised learning algorithms to flag unusual packet sizes, frequencies, and encrypted handshake behaviors.
- **TLS/SSL Forensic Auditor:** Evaluates certificate validity, issuer trust chains, key lengths, and flags vulnerable or deprecated protocol versions.
- **Interactive Dashboard:** Built with Streamlit to offer real-time telemetry, visual charts, and downloadable forensic JSON and PDF summaries via ReportLab.

---

## 🚀 Local Setup

### Prerequisites
- Python 3.9 or higher
- [Wireshark / `tshark`](https://www.wireshark.org/) installed and available in your system `PATH` (required by `pyshark`)

### Installation & Running

1. **Clone the repository and enter the project directory:**
   ```bash
   git clone <your-repository-url>
   cd SecureMailScope
   ```

2. **(Optional) Create and activate a virtual environment:**
   ```bash
   python -m venv venv
   # Windows
   venv\Scripts\activate
   # macOS / Linux
   source venv/bin/activate
   ```

3. **Install Python dependencies:**
   ```bash
   pip install -r requirements.txt
   ```

4. **Launch the Streamlit app:**
   ```bash
   streamlit run app.py
   ```

Once open in your browser, you can either upload your own `.pcap` / `.pcapng` file or click **Load Sample Capture (real_tls_mail.pcap)** to test the dashboard immediately.

---

## 🏗️ Project Architecture

```text
SecureMailScope/
├── app.py                # Main Streamlit dashboard interface
├── pcap_engine.py        # Network packet parsing & PCAP stream processing
├── ai_engine.py          # Machine learning anomaly scoring models
├── cert_analyzer.py      # X.509 certificate & TLS handshake inspector
├── real_tls_mail.pcap    # Bundled sample PCAP for instant testing
├── packages.txt          # System packages for Streamlit Cloud (tshark)
├── requirements.txt      # Project dependencies
└── README.md             # Framework documentation
```
## 🎯 Chosen Vertical
**Open Innovation — Cybersecurity & AI-Assisted Network Forensics**  
*(Designed for Security Operations Center (SOC) analysts and network administrators auditing encrypted email infrastructure.)*

## 🧠 Approach and Logic
SecureMailScope uses a **hybrid forensic pipeline** that combines deterministic cryptographic protocol auditing with unsupervised machine learning:
1. **Passive Packet Dissection (`pcap_engine.py`):** Reconstructs TCP streams from `.pcap` / `.pcapng` files without active network probing, extracting email protocol commands (`SMTP`, `IMAP`, `POP3`) and TLS handshake metadata.
2. **Cryptographic & Certificate Scoring (`cert_analyzer.py` & `ai_engine.py`):** Evaluates negotiated TLS versions (flagging legacy TLS 1.0/1.1), weak cipher suites (`RC4`, `3DES`, `NULL`), missing `STARTTLS` upgrades, and X.509 certificate validity/key lengths to compute a `0–100` session security score.
3. **Unsupervised Anomaly Detection (`ai_engine.py`):** Uses Scikit-learn's **Isolation Forest** (`contamination=0.1`) on extracted numerical session features to flag statistical outliers in packet sizes and handshake behavior without requiring pre-labeled attack datasets.

## ⚙️ How the Solution Works
1. **Input:** The user uploads a `.pcap` / `.pcapng` capture or clicks **Load Sample Capture (`real_tls_mail.pcap`)** for instant testing.
2. **Processing:** The backend parses raw packets into structured session objects, audits certificate chains, and runs cryptographic scoring alongside Isolation Forest outlier prediction.
3. **Output & Reporting:** The Streamlit dashboard displays per-stream security scores, protocol/TLS metadata, and allows one-click export of structured **JSON** and **PDF** forensic audit reports.

## 📌 Assumptions Made
* **Offline Capture Scope:** Input `.pcap` / `.pcapng` files are assumed to be valid, uncorrupted packet captures containing standard TCP/IP email or TLS handshake traffic.
* **Passive Analysis Only:** The system assumes purely passive, offline analysis and does not decrypt encrypted TLS application payloads without session keys; instead, it audits handshake metadata, certificate chains, and traffic patterns.
* **Anomaly Baseline:** The Isolation Forest model assumes an expected outlier contamination rate of `10%` (`contamination=0.1`) across multi-stream captures.

