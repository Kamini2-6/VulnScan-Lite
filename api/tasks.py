from scanner.engine import scan
from scanner.safety import UnsafeTarget
from . import db
from .celery_app import celery

db.init_db()
print("TASKS LOADED, DB at", db.DB_PATH, flush=True)


@celery.task(name="run_scan", bind=True)
def run_scan(self, url: str) -> dict:
    try:
        result = scan(url)
        db.save_scan(self.request.id, result)
        print("SAVED SCAN", self.request.id, flush=True)
        return {"ok": True, "result": result}
    except UnsafeTarget as e:
        return {"ok": False, "error": str(e)}
    except Exception:
        return {"ok": False,
                "error": "Scan failed. The site may be unreachable or blocking requests."}