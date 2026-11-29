"""One passive GET request. Redirects are followed manually so every hop is validated."""
import requests
from urllib.parse import urljoin, urlparse
from .safety import normalize, assert_public_host

UA = "VulnScanLite/1.0 (passive scan)"
MAX_BYTES = 1_000_000


def fetch(raw_url: str, max_redirects: int = 5) -> dict:
    url = normalize(raw_url)
    chain = []
    for _ in range(max_redirects + 1):
        assert_public_host(urlparse(url).hostname)
        r = requests.get(url, headers={"User-Agent": UA}, timeout=10,
                         allow_redirects=False, stream=True)
        body = r.raw.read(MAX_BYTES, decode_content=True)
        chain.append(url)
        if r.is_redirect and r.headers.get("Location"):
            url = urljoin(url, r.headers["Location"])
            continue
        return {
            "url": url,
            "status": r.status_code,
            "headers": dict(r.headers),
            "body": body.decode(r.encoding or "utf-8", errors="replace"),
            "chain": chain,
        }
    raise RuntimeError("Too many redirects.")