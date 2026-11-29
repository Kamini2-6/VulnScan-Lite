from . import headers, ssl_check, cms
from .fetch import fetch
from .grader import grade


def scan(url: str) -> dict:
    resp = fetch(url)
    checks = headers.run(resp) + ssl_check.run(resp) + cms.run(resp)
    return {"target": resp["url"], **grade(checks)}