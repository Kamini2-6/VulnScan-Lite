import certifi
import socket
import ssl
import time
from urllib.parse import urlparse
from .models import Check
from .safety import assert_public_host

WEAK_PROTOCOLS = {"SSLv2", "SSLv3", "TLSv1", "TLSv1.1"}
FIX_CERT = "Get a free trusted certificate:\nsudo certbot --nginx -d yourdomain.com"
FIX_TLS = "# Nginx\nssl_protocols TLSv1.2 TLSv1.3;"
FIX_CIPHER = "# Nginx\nssl_ciphers 'ECDHE+AESGCM:ECDHE+CHACHA20';"


def run(resp: dict) -> list[Check]:
    host = urlparse(resp["url"]).hostname
    assert_public_host(host)
    ctx = ssl.create_default_context(cafile=certifi.where())   # verifies chain and hostname
    try:
        with socket.create_connection((host, 443), timeout=10) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as s:
                cert, cipher, proto = s.getpeercert(), s.cipher(), s.version()
    except ssl.SSLCertVerificationError as e:
        return [Check("ssl", "certificate_valid", False, -20,
                      f"Certificate failed verification: {e.verify_message}", FIX_CERT)]
    except (OSError, ssl.SSLError) as e:
        return [Check("ssl", "https_available", False, -20,
                      f"No working HTTPS on port 443 ({e}).", FIX_CERT)]

    checks = [Check("ssl", "certificate_valid", True, 10,
                    "Trusted chain, hostname matches.")]

    days = int((ssl.cert_time_to_seconds(cert["notAfter"]) - time.time()) // 86400)
    ok = days >= 30
    checks.append(Check("ssl", "certificate_expiry", ok, 5 if ok else -10,
                        f"Expires in {days} days.",
                        "" if ok else "Renew now and automate with: certbot renew"))

    weak = proto in WEAK_PROTOCOLS
    checks.append(Check("ssl", "protocol_version", not weak, -10 if weak else 5,
                        f"Negotiated {proto}.", FIX_TLS if weak else ""))

    name, _, bits = cipher
    strong = bits >= 128 and "RC4" not in name and "3DES" not in name
    checks.append(Check("ssl", "cipher_strength", strong, 5 if strong else -10,
                        f"{name} ({bits}-bit).", "" if strong else FIX_CIPHER))
    return checks