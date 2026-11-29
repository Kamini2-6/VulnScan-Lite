from celery.result import AsyncResult
from flask import Flask, jsonify, request
from flask_cors import CORS

from scanner.safety import UnsafeTarget, normalize
from .celery_app import celery
from .tasks import run_scan

app = Flask(__name__)
CORS(app)  # lets the React dev server call this API


@app.get("/api/health")
def health():
    return jsonify(status="ok")


@app.post("/api/scan")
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
def scan_status(scan_id):
    job = AsyncResult(scan_id, app=celery)

    if job.state in ("PENDING", "RECEIVED"):
        return jsonify(id=scan_id, status="queued")
    if job.state in ("STARTED", "RETRY"):
        return jsonify(id=scan_id, status="running")
    if job.state == "FAILURE":
        return jsonify(id=scan_id, status="failed", error="Scan failed unexpectedly.")

    payload = job.result  # SUCCESS
    if payload.get("ok"):
        return jsonify(id=scan_id, status="done", result=payload["result"])
    return jsonify(id=scan_id, status="failed", error=payload["error"])


if __name__ == "__main__":
    app.run(debug=True, port=5000)