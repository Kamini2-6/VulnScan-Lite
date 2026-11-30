import { useEffect, useRef, useState } from "react";
import Gauge from "./components/Gauge";
import Checks from "./components/Checks";
import History from "./components/History";

export default function App() {
  const [url, setUrl] = useState("");
  const [scan, setScan] = useState(null); // { id, status, result?, error? }
  const [history, setHistory] = useState([]);
  const [error, setError] = useState("");
  const timer = useRef(null);

  const stop = () => clearInterval(timer.current);
  useEffect(() => stop, []);

  async function loadHistory(target) {
    try {
      const res = await fetch(`/api/history?url=${encodeURIComponent(target)}`);
      if (res.ok) setHistory((await res.json()).scans);
    } catch {
      /* history is optional; ignore errors */
    }
  }

  async function poll(id) {
    try {
      const res = await fetch(`/api/scan/${id}/status`);
      if (!res.ok) return; // e.g. rate limited; try again on the next tick
      const data = await res.json();
      setScan(data);
      if (data.status === "done" || data.status === "failed") {
        stop();
        if (data.status === "done") loadHistory(data.result.target);
      }
    } catch {
      setError("Lost connection to the server.");
      stop();
    }
  }

  async function start(e) {
    e.preventDefault();
    stop();
    setError("");
    setScan(null);
    setHistory([]);
    try {
      const res = await fetch("/api/scan", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ url }),
      });
      const data = await res.json();
      if (!res.ok) return setError(data.error || "Could not start the scan.");
      setScan({ id: data.id, status: "queued" });
      timer.current = setInterval(() => poll(data.id), 2000); // every 2 seconds
    } catch {
      setError("Cannot reach the server. Is the API running?");
    }
  }

  const busy = scan && (scan.status === "queued" || scan.status === "running");
  const result = scan?.status === "done" ? scan.result : null;

  return (
    <>
      <div className="banner">
        Only scan websites you own. This tool performs passive analysis only.
      </div>
      <main className="wrap">
        <h1 className="brand">VulnScan Lite</h1>

        <form className="scan-form" onSubmit={start}>
          <label htmlFor="url" className="sr-only">Website URL</label>
          <input id="url" value={url} onChange={(e) => setUrl(e.target.value)}
                 placeholder="myblog.com" required />
          <button type="submit" disabled={busy}>{busy ? "Scanning…" : "Scan"}</button>
        </form>

        {error && <p className="msg error">{error}</p>}
        {busy && <p className="msg">Scan {scan.status}… this takes 10–30 seconds.</p>}
        {scan?.status === "failed" && <p className="msg error">{scan.error}</p>}

        {result && (
          <>
            <div className="report-bar">
              <p className="msg">Report for {result.target}</p>
              <a className="btn" href={`/api/scan/${scan.id}/pdf`}>Download PDF report</a>
            </div>
            <div className="grid">
              <Gauge score={result.score} grade={result.grade}
                     passed={result.passed.length} failed={result.failed.length} />
              <Checks passed={result.passed} failed={result.failed} />
            </div>
            <History scans={history} />
          </>
        )}
      </main>
    </>
  );
}