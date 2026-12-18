"""Localhost web dashboard for FileWatch (zero external dependencies)."""
from __future__ import annotations

import hashlib
import hmac
import json
import threading
import time
from datetime import datetime
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

from filewatch import FileMonitor, SignedBaseline, configure_logging, load_config

PROJECT_DIR = Path(__file__).resolve().parent
CONFIG_PATH = PROJECT_DIR / "config.json"
LOG_PATH = PROJECT_DIR / "filewatch.log"
BASELINE_PATH = PROJECT_DIR / "baseline.json"
KEY_PATH = PROJECT_DIR / ".filewatch.key"

HOST = "127.0.0.1"
PREFERRED_PORTS = [8080, 5050, 8765, 8888, 9090, 0]


def now_str() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


class MonitorController:
    """Thread-safe wrapper around FileWatch's SignedBaseline and FileMonitor."""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.config = load_config(CONFIG_PATH)
        watch_path = Path(self.config["watch_path"])
        if not watch_path.is_absolute():
            watch_path = PROJECT_DIR / watch_path
        self.watch_path = watch_path.resolve()
        self.logger = configure_logging(LOG_PATH)
        self.baseline = SignedBaseline(BASELINE_PATH, KEY_PATH, self.logger)
        self.monitor = FileMonitor(
            self.watch_path,
            self.config["interval_seconds"],
            self.config["ignore_patterns"],
            self.logger,
            self.baseline,
        )
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._running = False
        self._previous: dict[str, str] = {}
        self._last_scan: str | None = None
        self._started_at: str | None = None
        self._scan_count = 0
        self._last_error: str | None = None
        self._initialize_baseline()

    def _initialize_baseline(self) -> None:
        if not self.watch_path.exists() or not self.watch_path.is_dir():
            raise NotADirectoryError(f"Watch path is not a directory: {self.watch_path}")
        loaded = self.baseline.load()
        first_scan = self.monitor.scan()
        self._last_scan = now_str()
        self._scan_count = 1
        if loaded is None:
            previous = first_scan.files.copy()
            self.baseline.save(previous)
            self.logger.info("Baseline created with %d file(s).", len(previous))
        else:
            previous = loaded
            self.logger.info("Loaded baseline with %d file(s).", len(previous))
            for event, path in self.monitor.compare(previous, first_scan):
                self.monitor._report(event, path)
            previous.update(first_scan.files)
            for path in list(previous):
                if path not in first_scan.files and not self.monitor._under_unavailable(
                    path, first_scan.unavailable
                ):
                    previous.pop(path, None)
            self.baseline.save(previous)
        self._previous = previous

    def start(self) -> bool:
        with self.lock:
            if self._running:
                return False
            self._stop_event.clear()
            self._running = True
            self._started_at = now_str()
            self._last_error = None
            self.logger.info(
                "Watching: %s | scan interval: %ss",
                self.watch_path,
                self.config["interval_seconds"],
            )
            self._thread = threading.Thread(target=self._loop, name="filewatch-loop", daemon=True)
            self._thread.start()
            return True

    def stop(self) -> bool:
        with self.lock:
            if not self._running:
                return False
            self._running = False
            self._stop_event.set()
            thread = self._thread
        if thread and thread.is_alive():
            thread.join(timeout=3)
        self.logger.info("FileWatch stopped cleanly.")
        return True

    def _loop(self) -> None:
        interval = max(1, int(self.config["interval_seconds"]))
        while not self._stop_event.is_set():
            if self._stop_event.wait(interval):
                break
            self.scan_once()

    def scan_once(self) -> dict:
        with self.lock:
            try:
                current = self.monitor.scan()
                events = self.monitor.compare(self._previous, current)
                for event, path in events:
                    self.monitor._report(event, path)
                updated = current.files.copy()
                for path, digest in self._previous.items():
                    if path not in updated and self.monitor._under_unavailable(
                        path, current.unavailable
                    ):
                        updated[path] = digest
                if events:
                    self.baseline.save(updated)
                self._previous = updated
                self._last_scan = now_str()
                self._scan_count += 1
                self._last_error = None
                return {
                    "ok": True,
                    "events": [{"type": e, "path": p} for e, p in events],
                    "file_count": len(self._previous),
                    "unavailable": sorted(current.unavailable),
                }
            except Exception as exc:
                self._last_error = str(exc)
                self.logger.exception("Unexpected monitoring error; monitor will continue.")
                return {"ok": False, "error": str(exc)}

    def verify_hmac(self) -> dict:
        if not BASELINE_PATH.exists():
            return {"valid": False, "message": "baseline.json does not exist yet."}
        if not KEY_PATH.exists():
            return {"valid": False, "message": ".filewatch.key does not exist."}
        try:
            payload = json.loads(BASELINE_PATH.read_text(encoding="utf-8"))
            entries = payload["entries"]
            supplied = str(payload["hmac_sha256"])
            key = KEY_PATH.read_bytes()
            canonical = json.dumps(entries, sort_keys=True, separators=(",", ":")).encode("utf-8")
            expected = hmac.new(key, canonical, hashlib.sha256).hexdigest()
            if hmac.compare_digest(supplied, expected):
                return {
                    "valid": True,
                    "signature": supplied,
                    "message": "HMAC-SHA256 signature verified.",
                }
            return {
                "valid": False,
                "signature": supplied,
                "message": "HMAC verification FAILED. Baseline may have been tampered with.",
            }
        except (OSError, json.JSONDecodeError, KeyError, TypeError, ValueError) as exc:
            return {"valid": False, "message": f"Failed to verify baseline: {exc}"}

    def _read_logs(self, limit: int = 120) -> list[dict]:
        if not LOG_PATH.exists():
            return []
        try:
            lines = LOG_PATH.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            return []
        parsed: list[dict] = []
        for raw in lines[-limit:]:
            parts = [p.strip() for p in raw.split("|", 2)]
            if len(parts) == 3:
                timestamp, level, message = parts
            else:
                timestamp, level, message = "", "INFO", raw
            event = "INFO"
            if "ALERT: New file detected:" in message:
                event = "CREATED"
            elif "ALERT: File modified:" in message:
                event = "MODIFIED"
            elif "ALERT: File deleted:" in message:
                event = "DELETED"
            elif level == "ERROR":
                event = "ERROR"
            elif level == "WARNING":
                event = "WARNING"
            parsed.append(
                {
                    "timestamp": timestamp,
                    "level": level,
                    "event": event,
                    "message": message,
                }
            )
        parsed.reverse()
        return parsed

    def status(self) -> dict:
        with self.lock:
            files = [
                {"path": path, "sha256": digest}
                for path, digest in sorted(self._previous.items())
            ]
            running = self._running
            last_scan = self._last_scan
            started_at = self._started_at
            scan_count = self._scan_count
            last_error = self._last_error
        logs = self._read_logs(120)
        counts = {"CREATED": 0, "MODIFIED": 0, "DELETED": 0}
        for entry in logs:
            if entry["event"] in counts:
                counts[entry["event"]] += 1
        return {
            "running": running,
            "watch_path": str(self.watch_path),
            "interval_seconds": self.config["interval_seconds"],
            "ignore_patterns": self.config["ignore_patterns"],
            "started_at": started_at,
            "last_scan": last_scan,
            "scan_count": scan_count,
            "last_error": last_error,
            "files": files,
            "file_count": len(files),
            "alerts": counts,
            "hmac": self.verify_hmac(),
            "logs": logs,
        }


HTML_PAGE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>FileWatch — Local File Integrity Monitor</title>
<style>
  :root {
    --bg: #0f172a;
    --panel: #1e293b;
    --panel-alt: #162032;
    --border: #334155;
    --text: #e2e8f0;
    --muted: #94a3b8;
    --accent: #38bdf8;
    --ok: #22c55e;
    --ok-bg: rgba(34, 197, 94, 0.14);
    --warn: #f59e0b;
    --warn-bg: rgba(245, 158, 11, 0.14);
    --bad: #ef4444;
    --bad-bg: rgba(239, 68, 68, 0.14);
    --info-bg: rgba(56, 189, 248, 0.14);
    --mono: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    --sans: system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    background: var(--bg);
    color: var(--text);
    font-family: var(--sans);
    line-height: 1.5;
  }
  .container {
    max-width: 1180px;
    margin: 0 auto;
    padding: 24px 20px 40px;
  }
  header {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 16px;
    margin-bottom: 22px;
  }
  .brand h1 {
    margin: 0;
    font-size: 1.55rem;
    letter-spacing: -0.02em;
    display: flex;
    align-items: center;
    gap: 10px;
  }
  .brand p {
    margin: 4px 0 0;
    color: var(--muted);
    font-size: 0.9rem;
    font-family: var(--mono);
    word-break: break-all;
  }
  .badge {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    padding: 4px 10px;
    border-radius: 999px;
    font-size: 0.78rem;
    font-weight: 600;
    letter-spacing: 0.02em;
    text-transform: uppercase;
  }
  .badge .dot {
    width: 8px;
    height: 8px;
    border-radius: 50%;
    background: currentColor;
  }
  .badge.ok { color: var(--ok); background: var(--ok-bg); }
  .badge.bad { color: var(--bad); background: var(--bad-bg); }
  .badge.warn { color: var(--warn); background: var(--warn-bg); }
  .badge.info { color: var(--accent); background: var(--info-bg); }
  .actions {
    display: flex;
    flex-wrap: wrap;
    gap: 8px;
  }
  button {
    border: 1px solid var(--border);
    background: var(--panel);
    color: var(--text);
    padding: 8px 14px;
    border-radius: 8px;
    font-size: 0.88rem;
    font-weight: 600;
    cursor: pointer;
    transition: background 0.15s, border-color 0.15s, opacity 0.15s;
  }
  button:hover:not(:disabled) {
    background: #273549;
    border-color: #475569;
  }
  button:disabled { opacity: 0.45; cursor: not-allowed; }
  button.primary {
    background: #0284c7;
    border-color: #0ea5e9;
    color: #fff;
  }
  button.primary:hover:not(:disabled) { background: #0369a1; }
  button.danger {
    background: rgba(239, 68, 68, 0.16);
    border-color: rgba(239, 68, 68, 0.5);
    color: #fca5a5;
  }
  button.danger:hover:not(:disabled) { background: rgba(239, 68, 68, 0.28); }
  .stats {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(175px, 1fr));
    gap: 14px;
    margin-bottom: 18px;
  }
  .card {
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 12px;
    padding: 16px 18px;
  }
  .stat-label {
    font-size: 0.78rem;
    color: var(--muted);
    text-transform: uppercase;
    letter-spacing: 0.04em;
  }
  .stat-value {
    margin-top: 6px;
    font-size: 1.5rem;
    font-weight: 700;
    font-variant-numeric: tabular-nums;
  }
  .stat-sub {
    margin-top: 4px;
    font-size: 0.8rem;
    color: var(--muted);
  }
  .grid {
    display: grid;
    grid-template-columns: 1.1fr 1fr;
    gap: 16px;
  }
  @media (max-width: 920px) {
    .grid { grid-template-columns: 1fr; }
  }
  .section-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    margin-bottom: 12px;
  }
  .section-head h2 {
    margin: 0;
    font-size: 1.02rem;
  }
  .table-wrap {
    overflow-x: auto;
    max-height: 410px;
    overflow-y: auto;
    border: 1px solid var(--border);
    border-radius: 8px;
    background: var(--panel-alt);
  }
  table {
    width: 100%;
    border-collapse: collapse;
    font-size: 0.86rem;
  }
  th, td {
    text-align: left;
    padding: 9px 12px;
    border-bottom: 1px solid rgba(51, 65, 85, 0.7);
    vertical-align: top;
  }
  th {
    position: sticky;
    top: 0;
    background: #1a2538;
    color: var(--muted);
    font-size: 0.75rem;
    text-transform: uppercase;
    letter-spacing: 0.04em;
  }
  tr:last-child td { border-bottom: none; }
  .mono { font-family: var(--mono); font-size: 0.8rem; word-break: break-all; }
  .muted { color: var(--muted); }
  .chips {
    display: flex;
    flex-wrap: wrap;
    gap: 6px;
    margin-top: 12px;
  }
  .chip {
    font-family: var(--mono);
    font-size: 0.76rem;
    padding: 3px 8px;
    border-radius: 6px;
    background: var(--panel-alt);
    border: 1px solid var(--border);
    color: #cbd5e1;
  }
  .toast {
    margin-bottom: 14px;
    padding: 10px 14px;
    border-radius: 8px;
    font-size: 0.88rem;
    border: 1px solid var(--border);
    background: var(--panel);
    display: none;
  }
  .toast.show { display: block; }
  .toast.ok { border-color: rgba(34, 197, 94, 0.45); background: var(--ok-bg); color: #bbf7d0; }
  .toast.bad { border-color: rgba(239, 68, 68, 0.45); background: var(--bad-bg); color: #fecaca; }
  .toast.info { border-color: rgba(56, 189, 248, 0.45); background: var(--info-bg); color: #bae6fd; }
  .filters {
    display: flex;
    gap: 6px;
    flex-wrap: wrap;
  }
  .filter-btn {
    padding: 4px 10px;
    font-size: 0.75rem;
    border-radius: 999px;
  }
  .filter-btn.active {
    background: var(--info-bg);
    border-color: var(--accent);
    color: var(--accent);
  }
  .hmac-bar {
    margin-top: 16px;
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    font-size: 0.86rem;
  }
</style>
</head>
<body>
<div class="container">
  <header>
    <div class="brand">
      <h1>
        FileWatch
        <span id="statusBadge" class="badge info"><span class="dot"></span>Connecting</span>
      </h1>
      <p id="watchPath">Loading...</p>
    </div>
    <div class="actions">
      <button id="startBtn" class="primary" onclick="postAction('/api/start', 'Monitor started.')">Start</button>
      <button id="stopBtn" class="danger" onclick="postAction('/api/stop', 'Monitor stopped cleanly.')">Stop</button>
      <button onclick="scanNow()">Scan Now</button>
      <button onclick="verifyHmac()">Verify HMAC</button>
    </div>
  </header>

  <div id="toast" class="toast"></div>

  <div class="stats">
    <div class="card">
      <div class="stat-label">Tracked Files</div>
      <div id="fileCount" class="stat-value">-</div>
      <div id="intervalSub" class="stat-sub">Interval: -</div>
    </div>
    <div class="card">
      <div class="stat-label">Created Alerts</div>
      <div id="createdCount" class="stat-value" style="color: var(--ok);">0</div>
      <div class="stat-sub">In recent log</div>
    </div>
    <div class="card">
      <div class="stat-label">Modified Alerts</div>
      <div id="modifiedCount" class="stat-value" style="color: var(--warn);">0</div>
      <div class="stat-sub">In recent log</div>
    </div>
    <div class="card">
      <div class="stat-label">Deleted Alerts</div>
      <div id="deletedCount" class="stat-value" style="color: var(--bad);">0</div>
      <div class="stat-sub">In recent log</div>
    </div>
    <div class="card">
      <div class="stat-label">Scans Completed</div>
      <div id="scanCount" class="stat-value">0</div>
      <div id="lastScanSub" class="stat-sub">Last scan: -</div>
    </div>
  </div>

  <div class="grid">
    <section class="card">
      <div class="section-head">
        <h2>Baseline Files (SHA-256)</h2>
        <span id="hmacBadge" class="badge ok"><span class="dot"></span>HMAC OK</span>
      </div>
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Relative Path</th>
              <th>SHA-256 Digest</th>
            </tr>
          </thead>
          <tbody id="filesBody">
            <tr><td colspan="2" class="muted">Loading baseline files...</td></tr>
          </tbody>
        </table>
      </div>
      <div class="chips" id="ignoreChips"></div>
    </section>

    <section class="card">
      <div class="section-head">
        <h2>Live Activity &amp; Alerts</h2>
        <div class="filters">
          <button class="filter-btn active" data-filter="ALL" onclick="setFilter('ALL')">All</button>
          <button class="filter-btn" data-filter="ALERTS" onclick="setFilter('ALERTS')">Alerts Only</button>
        </div>
      </div>
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th style="width: 145px;">Time</th>
              <th style="width: 92px;">Event</th>
              <th>Message</th>
            </tr>
          </thead>
          <tbody id="logsBody">
            <tr><td colspan="3" class="muted">Loading log entries...</td></tr>
          </tbody>
        </table>
      </div>
      <div class="hmac-bar">
        <span class="muted">Signature: <span id="hmacSig" class="mono">-</span></span>
        <span class="muted">Auto-refresh: 2s</span>
      </div>
    </section>
  </div>
</div>

<script>
let currentFilter = 'ALL';
let lastLogs = [];

function showToast(msg, kind = 'info') {
  const el = document.getElementById('toast');
  el.textContent = msg;
  el.className = 'toast show ' + kind;
  clearTimeout(window.__toastTimer);
  window.__toastTimer = setTimeout(() => { el.className = 'toast'; }, 4000);
}

function setFilter(filter) {
  currentFilter = filter;
  document.querySelectorAll('.filter-btn').forEach(btn => {
    btn.classList.toggle('active', btn.dataset.filter === filter);
  });
  renderLogs(lastLogs);
}

function badgeClass(event) {
  if (event === 'CREATED') return 'ok';
  if (event === 'MODIFIED' || event === 'WARNING') return 'warn';
  if (event === 'DELETED' || event === 'ERROR') return 'bad';
  return 'info';
}

function renderLogs(logs) {
  const body = document.getElementById('logsBody');
  const rows = currentFilter === 'ALERTS'
    ? logs.filter(l => ['CREATED', 'MODIFIED', 'DELETED', 'ERROR', 'WARNING'].includes(l.event))
    : logs;
  body.textContent = '';
  if (!rows.length) {
    const tr = document.createElement('tr');
    const td = document.createElement('td');
    td.colSpan = 3;
    td.className = 'muted';
    td.textContent = 'No matching log entries.';
    tr.appendChild(td);
    body.appendChild(tr);
    return;
  }
  for (const item of rows) {
    const tr = document.createElement('tr');

    const tdTime = document.createElement('td');
    tdTime.className = 'mono muted';
    tdTime.textContent = item.timestamp || '-';

    const tdEvent = document.createElement('td');
    const span = document.createElement('span');
    span.className = 'badge ' + badgeClass(item.event);
    span.textContent = item.event;
    tdEvent.appendChild(span);

    const tdMsg = document.createElement('td');
    tdMsg.textContent = item.message;

    tr.appendChild(tdTime);
    tr.appendChild(tdEvent);
    tr.appendChild(tdMsg);
    body.appendChild(tr);
  }
}

function renderFiles(files) {
  const body = document.getElementById('filesBody');
  body.textContent = '';
  if (!files.length) {
    const tr = document.createElement('tr');
    const td = document.createElement('td');
    td.colSpan = 2;
    td.className = 'muted';
    td.textContent = 'No files currently tracked.';
    tr.appendChild(td);
    body.appendChild(tr);
    return;
  }
  for (const f of files) {
    const tr = document.createElement('tr');
    const tdPath = document.createElement('td');
    tdPath.className = 'mono';
    tdPath.textContent = f.path;
    const tdHash = document.createElement('td');
    tdHash.className = 'mono muted';
    tdHash.textContent = f.sha256;
    tr.appendChild(tdPath);
    tr.appendChild(tdHash);
    body.appendChild(tr);
  }
}

async function refresh() {
  try {
    const res = await fetch('/api/status', { cache: 'no-store' });
    if (!res.ok) throw new Error('HTTP ' + res.status);
    const data = await res.json();

    const badge = document.getElementById('statusBadge');
    badge.textContent = '';
    const dot = document.createElement('span');
    dot.className = 'dot';
    badge.appendChild(dot);
    badge.appendChild(document.createTextNode(data.running ? 'Watching' : 'Stopped'));
    badge.className = 'badge ' + (data.running ? 'ok' : 'warn');

    document.getElementById('startBtn').disabled = data.running;
    document.getElementById('stopBtn').disabled = !data.running;
    document.getElementById('watchPath').textContent = data.watch_path;
    document.getElementById('fileCount').textContent = data.file_count;
    document.getElementById('intervalSub').textContent = 'Interval: ' + data.interval_seconds + 's';
    document.getElementById('createdCount').textContent = data.alerts.CREATED;
    document.getElementById('modifiedCount').textContent = data.alerts.MODIFIED;
    document.getElementById('deletedCount').textContent = data.alerts.DELETED;
    document.getElementById('scanCount').textContent = data.scan_count;
    document.getElementById('lastScanSub').textContent = 'Last scan: ' + (data.last_scan || '-');

    const hmacBadge = document.getElementById('hmacBadge');
    hmacBadge.textContent = '';
    const hdot = document.createElement('span');
    hdot.className = 'dot';
    hmacBadge.appendChild(hdot);
    hmacBadge.appendChild(document.createTextNode(data.hmac.valid ? 'HMAC Verified' : 'HMAC Invalid'));
    hmacBadge.className = 'badge ' + (data.hmac.valid ? 'ok' : 'bad');
    document.getElementById('hmacSig').textContent = data.hmac.signature
      ? data.hmac.signature.slice(0, 24) + '...'
      : '-';

    const chips = document.getElementById('ignoreChips');
    chips.textContent = '';
    const label = document.createElement('span');
    label.className = 'muted';
    label.style.fontSize = '0.78rem';
    label.style.alignSelf = 'center';
    label.textContent = 'Ignored:';
    chips.appendChild(label);
    for (const pat of data.ignore_patterns) {
      const c = document.createElement('span');
      c.className = 'chip';
      c.textContent = pat;
      chips.appendChild(c);
    }

    renderFiles(data.files);
    lastLogs = data.logs;
    renderLogs(lastLogs);
  } catch (err) {
    const badge = document.getElementById('statusBadge');
    badge.className = 'badge bad';
    badge.textContent = 'Disconnected';
  }
}

async function postAction(path, successMsg) {
  try {
    const res = await fetch(path, { method: 'POST' });
    const data = await res.json();
    showToast(data.message || successMsg, 'ok');
    await refresh();
  } catch (err) {
    showToast('Request failed: ' + err.message, 'bad');
  }
}

async function scanNow() {
  try {
    const res = await fetch('/api/scan', { method: 'POST' });
    const data = await res.json();
    if (!data.ok) {
      showToast('Scan error: ' + data.error, 'bad');
    } else if (data.events.length) {
      showToast('Scan complete — ' + data.events.length + ' change(s) detected.', 'info');
    } else {
      showToast('Scan complete — no changes detected.', 'ok');
    }
    await refresh();
  } catch (err) {
    showToast('Scan failed: ' + err.message, 'bad');
  }
}

async function verifyHmac() {
  try {
    const res = await fetch('/api/verify', { method: 'POST' });
    const data = await res.json();
    showToast(data.message, data.valid ? 'ok' : 'bad');
    await refresh();
  } catch (err) {
    showToast('Verification failed: ' + err.message, 'bad');
  }
}

refresh();
setInterval(refresh, 2000);
</script>
</body>
</html>
"""


def make_handler(controller: MonitorController):
    class DashboardHandler(BaseHTTPRequestHandler):
        def _send_json(self, payload: dict, status: int = HTTPStatus.OK) -> None:
            raw = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:
            parsed = urlparse(self.path).path
            if parsed in ("/", "/index.html"):
                raw = HTML_PAGE.encode("utf-8")
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
                return
            if parsed == "/api/status":
                self._send_json(controller.status())
                return
            self._send_json({"error": "Not found"}, status=HTTPStatus.NOT_FOUND)

        def do_POST(self) -> None:
            parsed = urlparse(self.path).path
            if parsed == "/api/start":
                started = controller.start()
                self._send_json(
                    {"ok": True, "message": "Monitor started." if started else "Monitor is already running."}
                )
                return
            if parsed == "/api/stop":
                stopped = controller.stop()
                self._send_json(
                    {"ok": True, "message": "Monitor stopped cleanly." if stopped else "Monitor is already stopped."}
                )
                return
            if parsed == "/api/scan":
                self._send_json(controller.scan_once())
                return
            if parsed == "/api/verify":
                self._send_json(controller.verify_hmac())
                return
            self._send_json({"error": "Not found"}, status=HTTPStatus.NOT_FOUND)

        def log_message(self, format: str, *args) -> None:
            # Keep console output focused on FileWatch events rather than poll noise.
            return

    return DashboardHandler


def bind_server(handler_cls) -> tuple[ThreadingHTTPServer, int]:
    last_err: OSError | None = None
    for port in PREFERRED_PORTS:
        try:
            server = ThreadingHTTPServer((HOST, port), handler_cls)
            return server, int(server.server_address[1])
        except OSError as exc:
            last_err = exc
    raise last_err if last_err else OSError("Could not bind to a local port.")


def main() -> int:
    controller = MonitorController()
    server, port = bind_server(make_handler(controller))
    controller.start()
    print(f"FileWatch dashboard running at http://{HOST}:{port}/", flush=True)
    print("Press Ctrl+C to stop.", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down FileWatch dashboard...", flush=True)
    finally:
        controller.stop()
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
