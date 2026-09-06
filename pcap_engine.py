import pyshark
import asyncio

def analyze_pcap(pcap_path):
    # Set an asyncio event loop for Streamlit's script thread
    try:
        loop = asyncio.get_event_loop()
    except RuntimeError:
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)

    cap = pyshark.FileCapture(
        pcap_path,
        display_filter="smtp || imap || pop || tls"
    )

    sessions = []
    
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
            
    cap.close()
    return sessions