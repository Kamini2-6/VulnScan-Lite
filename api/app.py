from io import BytesIO

from celery.result import AsyncResult
from flask import Flask, jsonify, request, send_file
from flask_cors import CORS
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address

from scanner.safety import UnsafeTarget, normalize
from . import db
from .celery_app import REDIS_URL, celery
from .pdf_report import build_pdf
from .tasks import run_scan

db.init_db()

app = Flask(__name__)
CORS(app)

limiter = Limiter(
    get_remote_address,
    app=app,
    storage_uri=REDIS_URL,           # counters live in Redis (Memurai)
    default_limits=["120 per minute"],
)


@app.errorhandler(429)
def too_many(_e):
    return jsonify(error="Too many requests. Please wait a minute and try again."), 429


@app.get("/")
def index():
    return jsonify(name="VulnScan Lite API", health="/api/health")


@app.get("/api/health")
@limiter.exempt
def health():
    return jsonify(status="ok")


@app.post("/api/scan")
@limiter.limit("5 per minute; 30 per hour")
def start_scan():
    data = request.get_json(silent=True) or {}
    raw = (data.get("url") or "").strip()
    if not raw:
        return jsonify(error="Please provide a URL."), 400
    try:
        url = normalize(raw)
    except UnsafeTarget as e:
        return jsonify(error=str(e)), 400
    job = run_scan.delay(url)
    return jsonify(id=job.id, status="queued"), 202


@app.get("/api/scan/<scan_id>/status")
@limiter.limit("60 per minute")      # polling every 2s = 30 per minute
def scan_status(scan_id):
    job = AsyncResult(scan_id, app=celery)
    if job.state in ("PENDING", "RECEIVED"):
        return jsonify(id=scan_id, status="queued")
    if job.state in ("STARTED", "RETRY"):
        return jsonify(id=scan_id, status="running")
    if job.state == "FAILURE":
        return jsonify(id=scan_id, status="failed", error="Scan failed unexpectedly.")
    payload = job.result
    if payload.get("ok"):
        return jsonify(id=scan_id, status="done", result=payload["result"])
    return jsonify(id=scan_id, status="failed", error=payload["error"])


@app.get("/api/scan/<scan_id>/pdf")
@limiter.limit("20 per minute")
def scan_pdf(scan_id):
    row = db.get_scan(scan_id)
    if not row:
        return jsonify(error="Report not found."), 404
    pdf = build_pdf(row["result"], row["created_at"])
    return send_file(BytesIO(pdf), mimetype="application/pdf",
                     as_attachment=True,
                     download_name=f"vulnscan-{row['domain']}.pdf")


@app.get("/api/history")
@limiter.limit("60 per minute")
def scan_history():
    raw = (request.args.get("url") or "").strip()
    if not raw:
        return jsonify(error="Please provide a URL."), 400
    domain = db.domain_of(raw)
    return jsonify(domain=domain, scans=db.history(domain))


if __name__ == "__main__":
    app.run(debug=True, port=5000)