from scanner.engine import scan
from scanner.safety import UnsafeTarget
from .celery_app import celery


@celery.task(name="run_scan")
def run_scan(url: str) -> dict:
    try:
        return {"ok": True, "result": scan(url)}
    except UnsafeTarget as e:
        return {"ok": False, "error": str(e)}
    except Exception:
        return {"ok": False,
                "error": "Scan failed. The site may be unreachable or blocking requests."}