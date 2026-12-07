from cryptography import x509
from cryptography.hazmat.backends import default_backend
from datetime import datetime

def inspect_certificate(cert_bytes):
    try:
        if isinstance(cert_bytes, str):
            cert_bytes = bytes.fromhex(cert_bytes.replace(":", "").strip())
        cert = x509.load_der_x509_certificate(cert_bytes, default_backend())
        now = datetime.utcnow()

        is_expired = now > cert.not_valid_after or now < cert.not_valid_before
        public_key = cert.public_key()
        key_length = getattr(public_key, 'key_size', 'Unknown')
        sig_algo = cert.signature_algorithm_oid._name

        return {
            "subject": cert.subject.rfc4514_string(),
            "issuer": cert.issuer.rfc4514_string(),
            "is_expired": is_expired,
            "key_length": key_length,
            "signature_algorithm": sig_algo
        }
    except Exception:
        return {"error": "Failed to parse certificate payload", "is_expired": True}