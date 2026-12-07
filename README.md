# SecureMailScope 🔍

> **AI-Powered Email & TLS Traffic Forensic Analysis Framework**

> 🚀 **Live Demo:** [Launch SecureMailScope Live App](https://your-live-demo-link.streamlit.app) *(Placeholder — replace with your deployed URL)*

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
