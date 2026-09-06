# SecureMailScope 🔍

> **AI-Powered Email & TLS Traffic Forensic Analysis Framework**

SecureMailScope is an open-source network forensics and anomaly detection tool designed to analyze email protocol traffic (`SMTP`, `IMAP`, `POP3`) and inspect encrypted `TLS/SSL` handshakes. By combining low-level packet parsing with machine learning models, it helps security analysts detect suspicious encrypted communication patterns, untrusted certificate authorities, and legacy protocol usage.

---

## 🛠️ Key Features

- **PCAP Packet Engine:** Dissects raw `.pcap` / `.pcapng` files using Scapy to reconstruct network streams and extract handshake properties.
- **AI Anomaly Detection:** Implements Scikit-learn unsupervised learning algorithms to flag unusual packet sizes, frequencies, and encrypted handshake behaviors.
- **TLS/SSL Forensic Auditor:** Evaluates certificate validity, issuer trust chains, key lengths, and flags vulnerable or deprecated protocol versions.
- **Interactive Dashboard:** Built with Streamlit to offer real-time telemetry, visual charts, and downloadable forensic PDF summaries via ReportLab.

---

## 🏗️ Project Architecture

```text
SecureMailScope/
├── app.py              # Main Streamlit dashboard interface
├── pcap_engine.py      # Network packet parsing & PCAP stream processing
├── ai_engine.py        # Machine learning anomaly scoring models
├── cert_analyzer.py    # X.509 certificate & TLS handshake inspector
├── requirements.txt    # Project dependencies
└── README.md           # Framework documentation