import asyncio
import os
import re
import shutil
import pyshark

MAX_FILE_SIZE_BYTES = 10 * 1024 * 1024  # 10 MB strict limit

VALID_PCAP_MAGIC_BYTES = {
    b"\xd4\xc3\xb2\xa1": "PCAP (little-endian)",
    b"\xa1\xb2\xc3\xd4": "PCAP (big-endian)",
    b"\x4d\x3c\xb2\xa1": "PCAP nanosecond (little-endian)",
    b"\xa1\xb2\x3c\x4d": "PCAP nanosecond (big-endian)",
    b"\x0a\x0d\x0d\x0a": "PCAPNG",
}

ALLOWED_EXTENSIONS = {".pcap", ".pcapng"}


def sanitize_filename(filename: str) -> str:
    """Sanitize a user-supplied filename using basename extraction and regex filtering."""
    normalized = (filename or "").replace("\\", "/")
    base = os.path.basename(normalized)
    sanitized = re.sub(r"[^A-Za-z0-9._-]", "_", base).lstrip(".")
    if not sanitized:
        return "capture.pcap"
    return sanitized


def validate_pcap_bytes(data: bytes, filename: str = "capture.pcap") -> tuple[bool, str]:
    """Validate uploaded capture bytes against size limits, extension, and magic bytes."""
    sanitized_name = sanitize_filename(filename)
    _, ext = os.path.splitext(sanitized_name.lower())
    if ext not in ALLOWED_EXTENSIONS:
        return False, f"Unsupported file extension '{ext or 'none'}'. Only .pcap and .pcapng files are allowed."

    if not data:
        return False, "Uploaded file is empty."

    if len(data) > MAX_FILE_SIZE_BYTES:
        return False, f"File exceeds the strict 10 MB maximum size limit ({len(data) / (1024 * 1024):.2f} MB)."

    magic = data[:4]
    if len(magic) < 4 or magic not in VALID_PCAP_MAGIC_BYTES:
        return False, "Invalid PCAP/PCAPNG file header (magic bytes check failed)."

    return True, VALID_PCAP_MAGIC_BYTES[magic]


def validate_pcap_file(pcap_path: str) -> tuple[bool, str]:
    """Validate an on-disk capture file before passing it to PyShark or Scapy."""
    if not pcap_path or not os.path.isfile(pcap_path):
        return False, "Capture file does not exist."

    size = os.path.getsize(pcap_path)
    if size == 0:
        return False, "Capture file is empty."
    if size > MAX_FILE_SIZE_BYTES:
        return False, f"Capture file exceeds the strict 10 MB maximum size limit ({size / (1024 * 1024):.2f} MB)."

    with open(pcap_path, "rb") as f:
        magic = f.read(4)

    if len(magic) < 4 or magic not in VALID_PCAP_MAGIC_BYTES:
        return False, "Invalid PCAP/PCAPNG file header (magic bytes check failed)."

    return True, VALID_PCAP_MAGIC_BYTES[magic]


def _analyze_with_scapy(pcap_path: str) -> list[dict]:
    """Fallback PCAP parser using Scapy when tshark is unavailable locally."""
    from scapy.all import IP, IPv6, TCP, Raw, rdpcap

    packets = rdpcap(pcap_path)
    sessions = []

    smtp_ports = {25, 465, 587, 2525}
    imap_ports = {143, 993}
    pop_ports = {110, 995}

    for pkt in packets:
        if not pkt.haslayer(TCP):
            continue

        if pkt.haslayer(IP):
            src_ip = pkt[IP].src
            dst_ip = pkt[IP].dst
        elif pkt.haslayer(IPv6):
            src_ip = pkt[IPv6].src
            dst_ip = pkt[IPv6].dst
        else:
            src_ip = "Unknown"
            dst_ip = "Unknown"

        tcp = pkt[TCP]
        payload = bytes(pkt[Raw].load) if pkt.haslayer(Raw) else bytes(tcp.payload)
        if not payload:
            continue

        ports = {int(tcp.sport), int(tcp.dport)}
        upper_payload = payload.upper()

        is_tls_record = len(payload) >= 6 and payload[0] == 0x16 and payload[1] == 0x03
        is_smtp = bool(ports & smtp_ports) or any(
            kw in upper_payload for kw in (b"EHLO", b"HELO", b"STARTTLS", b"220 ")
        )
        is_imap = bool(ports & imap_ports) or b"IMAP" in upper_payload
        is_pop = bool(ports & pop_ports) or b"+OK" in upper_payload or b"STLS" in upper_payload

        if not (is_tls_record or is_smtp or is_imap or is_pop):
            continue

        protocol = "TLS" if is_tls_record else ("SMTP" if is_smtp else ("IMAP" if is_imap else "POP3"))
        has_starttls = False
        tls_version = None

        if is_smtp and (b"STARTTLS" in upper_payload or b"220 2.0.0 READY TO START TLS" in upper_payload):
            has_starttls = True
        elif (is_imap and b"STARTTLS" in upper_payload) or (is_pop and b"STLS" in upper_payload):
            has_starttls = True

        if is_tls_record:
            # Handshake ClientHello/ServerHello carries legacy/negotiated version at bytes 9..11
            if payload[5] in (0x01, 0x02) and len(payload) >= 11:
                tls_version = f"0x{payload[9]:02x}{payload[10]:02x}"
            else:
                tls_version = f"0x{payload[1]:02x}{payload[2]:02x}"

        sessions.append({
            "client_ip": src_ip,
            "server_ip": dst_ip,
            "protocol": protocol,
            "has_starttls": has_starttls,
            "tls_version": tls_version,
            "cipher_suite": None,
            "cert_raw": None,
        })

    return sessions


def analyze_pcap(pcap_path: str) -> list[dict]:
    """Validate and passively parse email/TLS streams from a PCAP/PCAPNG file."""
    is_valid, reason = validate_pcap_file(pcap_path)
    if not is_valid:
        raise ValueError(reason)

    # Use PyShark when tshark is installed; gracefully fall back to Scapy otherwise.
    if shutil.which("tshark") is None:
        return _analyze_with_scapy(pcap_path)

    # Set an asyncio event loop for Streamlit's script thread
    try:
        loop = asyncio.get_event_loop()
    except RuntimeError:
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)

    cap = None
    sessions = []
    try:
        cap = pyshark.FileCapture(
            pcap_path,
            display_filter="smtp || imap || pop || tls"
        )

        for packet in cap:
            try:
                session_info = {
                    "client_ip": getattr(packet.ip, 'src', 'Unknown') if hasattr(packet, 'ip') else 'Unknown',
                    "server_ip": getattr(packet.ip, 'dst', 'Unknown') if hasattr(packet, 'ip') else 'Unknown',
                    "protocol": packet.highest_layer,
                    "has_starttls": False,
                    "tls_version": None,
                    "cipher_suite": None,
                    "cert_raw": None
                }

                if hasattr(packet, 'smtp'):
                    payload = str(packet.smtp)
                    if 'STARTTLS' in payload or '220 2.0.0 Ready to start TLS' in payload:
                        session_info["has_starttls"] = True

                if hasattr(packet, 'tls'):
                    if hasattr(packet.tls, 'handshake_version'):
                        session_info["tls_version"] = packet.tls.handshake_version
                    if hasattr(packet.tls, 'handshake_ciphersuite'):
                        session_info["cipher_suite"] = packet.tls.handshake_ciphersuite
                    if hasattr(packet.tls, 'handshake_certificate'):
                        session_info["cert_raw"] = packet.tls.handshake_certificate

                sessions.append(session_info)

            except AttributeError:
                continue
    except Exception as exc:
        if "tshark" in str(exc).lower():
            return _analyze_with_scapy(pcap_path)
        raise
    finally:
        if cap is not None:
            cap.close()

    return sessions
