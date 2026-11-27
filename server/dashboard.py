#!/usr/bin/env python3
"""
DNS Covert Channel — Dashboard
"""

import json
import os
import glob
from datetime import datetime, timezone, timedelta
from functools import wraps
from pathlib import Path

from flask import Flask, request, redirect, url_for, session, jsonify

app = Flask(__name__)
app.secret_key = "dns-covert-channel-dashboard-key-2024"

DASHBOARD_PASSWORDS = ["Poptech@123", "Admin@123"]
RECEIVED_DIR = "/opt/covert-channel/received"
SURICATA_EVE = "/var/log/suricata/eve.json"


def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if not session.get("logged_in"):
            return redirect(url_for("login"))
        return f(*args, **kwargs)
    return decorated


def get_received_messages():
    messages = []
    if not os.path.isdir(RECEIVED_DIR):
        return messages
    for fpath in sorted(glob.glob(os.path.join(RECEIVED_DIR, "*.txt")), reverse=True):
        fname = os.path.basename(fpath)
        parts = fname.replace(".txt", "").split("_")
        channel = parts[0] if parts else "unknown"
        timestamp = parts[1] if len(parts) > 1 else ""
        source_ip = parts[2] if len(parts) > 2 else ""
        try:
            with open(fpath, "r", encoding="utf-8", errors="replace") as f:
                content = f.read().strip()
        except Exception:
            content = "(khong doc duoc)"
        if timestamp and len(timestamp) == 6:
            ts_fmt = f"{timestamp[:2]}:{timestamp[2:4]}:{timestamp[4:6]}"
        else:
            ts_fmt = timestamp
        mtime = os.path.getmtime(fpath)
        date_str = datetime.fromtimestamp(mtime).strftime("%Y-%m-%d")
        messages.append({
            "channel": channel,
            "time": ts_fmt,
            "date": date_str,
            "source": source_ip,
            "content": content,
            "size": len(content),
        })
    return messages[:100]


_alert_cache = []
_alert_offset = 0


def get_suricata_alerts():
    global _alert_cache, _alert_offset
    if not os.path.isfile(SURICATA_EVE):
        return _alert_cache
    try:
        file_size = os.path.getsize(SURICATA_EVE)
        if file_size < _alert_offset:
            _alert_offset = 0
            _alert_cache.clear()
        with open(SURICATA_EVE, "r") as f:
            f.seek(_alert_offset)
            new_lines = f.readlines()
            _alert_offset = f.tell()
        for line in new_lines:
            if '"alert"' not in line:
                continue
            try:
                evt = json.loads(line)
                if evt.get("event_type") == "alert":
                    sig = evt.get("alert", {}).get("signature", "")
                    sid = evt.get("alert", {}).get("signature_id", 0)
                    raw_ts = evt.get("timestamp", "")
                    try:
                        dt = datetime.fromisoformat(raw_ts)
                        vn = dt.astimezone(timezone(timedelta(hours=7)))
                        ts = vn.strftime("%Y-%m-%d %H:%M:%S")
                    except Exception:
                        ts = raw_ts[:19]
                    src = evt.get("src_ip", "")
                    dst = evt.get("dest_ip", "")
                    if "vpnoverdns" in sig.lower() or "dns" in sig.lower() and "tunnel" in sig.lower():
                        _alert_cache.append({"sig": sig, "sid": sid, "time": ts, "src": src, "dst": dst})
            except Exception:
                pass
    except Exception:
        pass
    return _alert_cache


_log_cache = []
_log_offset = 0


def get_suricata_log():
    global _log_cache, _log_offset
    if not os.path.isfile(SURICATA_EVE):
        return _log_cache
    try:
        file_size = os.path.getsize(SURICATA_EVE)
        if file_size < _log_offset:
            _log_offset = 0
            _log_cache.clear()
        with open(SURICATA_EVE, "r") as f:
            f.seek(_log_offset)
            new_lines = f.readlines()
            _log_offset = f.tell()
        for line in new_lines:
            try:
                evt = json.loads(line)
                etype = evt.get("event_type", "")
                if etype in ("stats", "flow", "http", "fileinfo", "tls"):
                    continue
                ts = evt.get("timestamp", "")[:19].replace("T", " ")
                src = evt.get("src_ip", "")
                dst = evt.get("dest_ip", "")
                extra = ""
                if etype == "alert":
                    extra = evt.get("alert", {}).get("signature", "")
                elif etype == "dns":
                    dns_d = evt.get("dns", {})
                    q = dns_d.get("queries", dns_d.get("query", []))
                    if isinstance(q, list) and q:
                        extra = q[0].get("rrname", "")
                    elif isinstance(q, dict):
                        extra = q.get("rrname", "")
                else:
                    extra = etype
                summary = f"[{ts}] [{etype.upper()}] {src} -> {dst} | {extra}".strip()
                _log_cache.append(summary)
            except Exception:
                pass
    except Exception:
        pass
    return _log_cache[-200:]


PAGE = """<!DOCTYPE html>
<html lang="vi">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>DNS Covert Channel</title>
<style>
:root {
    --bg: #0a0a0f;
    --card: #12131a;
    --border: #1e2030;
    --text: #e4e4e7;
    --dim: #71717a;
    --accent: #6366f1;
    --green: #22c55e;
    --red: #ef4444;
    --yellow: #eab308;
}
* { margin: 0; padding: 0; box-sizing: border-box; }
body { background: var(--bg); color: var(--text); font-family: 'Segoe UI', system-ui, -apple-system, sans-serif; }

.login-wrap { display: flex; align-items: center; justify-content: center; min-height: 100vh; }
.login-box { background: var(--card); border: 1px solid var(--border); border-radius: 16px; padding: 48px 40px; width: 400px; text-align: center; }
.login-box h1 { font-size: 22px; margin-bottom: 6px; }
.login-box p { color: var(--dim); font-size: 14px; margin-bottom: 28px; }
.login-box input { width: 100%; padding: 12px 16px; background: var(--bg); border: 1px solid var(--border); border-radius: 10px; color: var(--text); font-size: 15px; margin-bottom: 16px; outline: none; }
.login-box input:focus { border-color: var(--accent); }
.login-box button { width: 100%; padding: 12px; background: var(--accent); border: none; border-radius: 10px; color: white; font-size: 15px; cursor: pointer; font-weight: 600; }
.login-box button:hover { opacity: 0.9; }
.login-err { color: var(--red); font-size: 13px; margin-bottom: 12px; }

.header { padding: 20px 24px; border-bottom: 1px solid var(--border); display: flex; justify-content: space-between; align-items: center; }
.header h1 { font-size: 17px; font-weight: 600; }
.header .right { display: flex; align-items: center; gap: 16px; }
.header .dot { width: 7px; height: 7px; border-radius: 50%; background: var(--green); display: inline-block; animation: pulse 2s infinite; }
@keyframes pulse { 0%,100% { opacity:1; } 50% { opacity:0.3; } }
.header .dim { color: var(--dim); font-size: 13px; }
.header a { color: var(--dim); text-decoration: none; font-size: 13px; }

.wrap { max-width: 1280px; margin: 0 auto; padding: 24px 16px; }

.section-title { font-size: 13px; color: var(--dim); text-transform: uppercase; letter-spacing: 1px; margin-bottom: 12px; font-weight: 600; }

.card { background: var(--card); border: 1px solid var(--border); border-radius: 12px; margin-bottom: 20px; overflow: hidden; }

table { width: 100%; border-collapse: collapse; font-size: 14px; }
th { text-align: left; padding: 12px 16px; color: var(--dim); font-size: 12px; font-weight: 500; text-transform: uppercase; letter-spacing: 0.5px; border-bottom: 1px solid var(--border); }
td { padding: 12px 16px; border-bottom: 1px solid var(--border); }
tr:last-child td { border-bottom: none; }
tr:hover { background: rgba(99,102,241,0.04); }

.tag { display: inline-block; padding: 3px 10px; border-radius: 6px; font-size: 12px; font-weight: 600; }
.tag-blatant { background: rgba(239,68,68,0.12); color: var(--red); }
.tag-subdomain { background: rgba(34,197,94,0.12); color: var(--green); }
.tag-detect { background: rgba(239,68,68,0.12); color: var(--red); }
.tag-bypass { background: rgba(34,197,94,0.12); color: var(--green); }
.tag-na { background: rgba(234,179,8,0.12); color: var(--yellow); }

.mono { font-family: 'Cascadia Code', 'Fira Code', 'Consolas', monospace; font-size: 13px; }
.msg-content { max-width: 400px; word-break: break-all; }
.empty { color: var(--dim); padding: 32px 16px; text-align: center; font-size: 14px; }

.stats { display: grid; grid-template-columns: repeat(3, 1fr); gap: 12px; margin-bottom: 20px; }
@media (max-width: 600px) { .stats { grid-template-columns: 1fr; } }
.stat { background: var(--card); border: 1px solid var(--border); border-radius: 12px; padding: 20px; }
.stat-val { font-size: 32px; font-weight: 700; }
.stat-label { color: var(--dim); font-size: 13px; margin-top: 4px; }

.data-cols { display: grid; grid-template-columns: 1fr 1fr; gap: 20px; }
@media (max-width: 800px) { .data-cols { grid-template-columns: 1fr; } }

.filter-bar { display: flex; gap: 10px; margin-bottom: 20px; align-items: center; }
.filter-input { padding: 8px 14px; border-radius: 8px; border: 1px solid var(--border); background: var(--card); color: var(--text); font-size: 13px; font-family: inherit; outline: none; }
.filter-input:focus { border-color: var(--accent); }
.filter-btn { padding: 8px 16px; border-radius: 8px; border: 1px solid var(--border); background: var(--card); color: var(--dim); font-size: 13px; cursor: pointer; font-weight: 600; }
.filter-btn.active { background: var(--accent); color: white; border-color: var(--accent); }


.fresh td { animation: fadeIn 0.5s ease; background: rgba(99,102,241,0.06); }
@keyframes fadeIn { from { opacity:0; transform:translateY(-8px); } to { opacity:1; transform:translateY(0); } }

.alert-strip { background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 12px 20px; margin-bottom: 20px; font-size: 13px; display: flex; align-items: center; gap: 10px; transition: border-color 0.3s; }
.alert-strip.has-alerts { border-color: var(--red); }
.alert-strip .alert-icon { font-size: 10px; }

.modal-overlay { display:none; position:fixed; top:0; left:0; width:100%; height:100%; background:rgba(0,0,0,0.6); z-index:100; align-items:center; justify-content:center; }
.modal-overlay.show { display:flex; }
.modal-box { background:var(--card); border:1px solid var(--border); border-radius:16px; padding:32px; max-width:520px; width:90%; position:relative; }
.modal-close { position:absolute; top:12px; right:16px; font-size:22px; color:var(--dim); cursor:pointer; }
.modal-close:hover { color:var(--text); }
.modal-row { display:flex; justify-content:space-between; padding:10px 0; border-bottom:1px solid var(--border); font-size:14px; }
.modal-row:last-child { border-bottom:none; }
.modal-label { color:var(--dim); }
.modal-val { font-weight:600; font-family:'Cascadia Code','Fira Code','Consolas',monospace; font-size:13px; }
.modal-title { font-size:16px; font-weight:700; margin-bottom:20px; }

tr.clickable { cursor: pointer; }
tr.clickable:hover { background: rgba(99,102,241,0.08); }

.pager { display:flex; align-items:center; gap:6px; }
.pg-btn { width:28px; height:28px; border-radius:6px; border:1px solid var(--border); background:var(--card); color:var(--dim); cursor:pointer; font-size:14px; display:flex; align-items:center; justify-content:center; }
.pg-btn:hover { color:var(--text); border-color:var(--accent); }
.pg-info { font-size:12px; color:var(--dim); min-width:40px; text-align:center; }
</style>
</head>
<body>
%%BODY%%
</body>
</html>"""

LOGIN_HTML = """
<div class="login-wrap">
<div class="login-box">
    <h1>DNS Covert Channel</h1>
    <p>Dashboard giam sat</p>
    %%ERR%%
    <form method="POST">
        <input type="password" name="password" placeholder="Mat khau" autofocus>
        <button type="submit">Dang nhap</button>
    </form>
</div>
</div>"""


def build_dashboard_data(messages, suricata_alerts, suricata_log):
    total = len(messages)
    blatant_n = sum(1 for m in messages if m["channel"] == "blatant")
    subdomain_n = sum(1 for m in messages if m["channel"] == "subdomain")
    return {
        "total": total,
        "blatant": blatant_n,
        "subdomain": subdomain_n,
        "suricata_count": len(suricata_alerts),
        "suricata_alerts": suricata_alerts[:10],
        "suricata_log": suricata_log,
        "messages": messages,
    }


DASHBOARD_HTML = """
<div class="header">
    <h1>DNS Covert Channel</h1>
    <div class="right">
        <span class="dim"><span class="dot"></span> Live</span>
        <a href="/logout">Dang xuat</a>
    </div>
</div>
<div class="wrap">

    <!-- Stats -->
    <div class="stats">
        <div class="stat">
            <div class="stat-val" id="s-total">0</div>
            <div class="stat-label">Tong messages</div>
        </div>
        <div class="stat">
            <div class="stat-val" style="color:var(--red)" id="s-blatant">0</div>
            <div class="stat-label">Blatant (bi phat hien)</div>
        </div>
        <div class="stat">
            <div class="stat-val" style="color:var(--green)" id="s-subdomain">0</div>
            <div class="stat-label">Subdomain (khong alert trong test)</div>
        </div>
    </div>

    <!-- Suricata Log -->
    <div style="display:flex; align-items:center; justify-content:space-between; margin-bottom:12px;">
        <div class="section-title" style="margin-bottom:0;">Suricata Log (eve.json)</div>
        <button class="filter-btn active" id="btn-pause" onclick="togglePause()">Live</button>
    </div>
    <div class="card" style="max-height:350px; overflow-y:auto;">
        <pre id="suri-log" class="mono" style="padding:12px 16px; margin:0; white-space:pre-wrap; word-break:break-all; font-size:12px; line-height:1.6; color:var(--text);">Loading...</pre>
    </div>

    <!-- Date filter -->
    <div class="filter-bar">
        <input type="date" id="filter-date" class="filter-input" onchange="applyDateFilter()">
        <button class="filter-btn active" id="btn-now" onclick="setNow()">Now</button>
    </div>

    <!-- Detail modal -->
    <div class="modal-overlay" id="modal" onclick="if(event.target===this)closeModal()">
        <div class="modal-box">
            <div class="modal-close" onclick="closeModal()">&times;</div>
            <div id="modal-content"></div>
        </div>
    </div>

    <!-- Two columns: Blatant | Subdomain -->
    <div class="data-cols">

        <!-- Blatant -->
        <div>
            <div style="display:flex; align-items:center; justify-content:space-between; margin-bottom:12px;">
                <div class="section-title" style="color:var(--red); margin-bottom:0;">Blatant — Bi phat hien</div>
                <div class="pager">
                    <button class="pg-btn" onclick="pageChange('blatant',-1)">&lt;</button>
                    <span class="pg-info" id="blatant-page">0/0</span>
                    <button class="pg-btn" onclick="pageChange('blatant',1)">&gt;</button>
                </div>
            </div>
            <div class="card">
                <table>
                    <thead><tr><th>Thoi gian</th><th>Nguon</th><th>Noi dung</th></tr></thead>
                    <tbody id="blatant-body">
                        <tr><td colspan="3" class="empty">Chua co</td></tr>
                    </tbody>
                </table>
            </div>
        </div>

        <!-- Subdomain -->
        <div>
            <div style="display:flex; align-items:center; justify-content:space-between; margin-bottom:12px;">
                <div class="section-title" style="color:var(--green); margin-bottom:0;">Subdomain — khong alert trong test</div>
                <div class="pager">
                    <button class="pg-btn" onclick="pageChange('subdomain',-1)">&lt;</button>
                    <span class="pg-info" id="subdomain-page">0/0</span>
                    <button class="pg-btn" onclick="pageChange('subdomain',1)">&gt;</button>
                </div>
            </div>
            <div class="card">
                <table>
                    <thead><tr><th>Thoi gian</th><th>Nguon</th><th>Noi dung</th></tr></thead>
                    <tbody id="subdomain-body">
                        <tr><td colspan="3" class="empty">Chua co</td></tr>
                    </tbody>
                </table>
            </div>
        </div>

    </div>
</div>
<script>
let filterDate = null;
let logPaused = false;
const PAGE_SIZE = 5;
const pages = { blatant: 0, subdomain: 0 };
const allData = { blatant: [], subdomain: [] };

function togglePause() {
    logPaused = !logPaused;
    const btn = document.getElementById('btn-pause');
    btn.textContent = logPaused ? 'Paused' : 'Live';
    btn.classList.toggle('active', !logPaused);
    btn.style.color = logPaused ? 'var(--red)' : '';
}
function updateLog(logLines) {
    if (logPaused) return;
    const el = document.getElementById('suri-log');
    const lastLine = logLines.length > 0 ? logLines[logLines.length - 1] : '';
    if (el.dataset.last === lastLine) return;
    el.dataset.last = lastLine;
    if (logLines.length === 0) { el.textContent = 'Chua co log'; return; }
    el.textContent = logLines.slice(-80).reverse().join('\\n');
}

function applyDateFilter() {
    const val = document.getElementById('filter-date').value;
    filterDate = val || null;
    document.getElementById('btn-now').classList.toggle('active', !filterDate);
    pages.blatant = 0; pages.subdomain = 0;
    update();
}

function setNow() {
    filterDate = null;
    const now = new Date();
    const yyyy = now.getFullYear();
    const mm = String(now.getMonth()+1).padStart(2,'0');
    const dd = String(now.getDate()).padStart(2,'0');
    document.getElementById('filter-date').value = yyyy + '-' + mm + '-' + dd;
    document.getElementById('btn-now').classList.add('active');
    pages.blatant = 0; pages.subdomain = 0;
    update();
}

function setText(id, val) {
    const el = document.getElementById(id);
    if (el && el.textContent !== String(val)) el.textContent = val;
}

function pageChange(ch, dir) {
    const total = Math.ceil(allData[ch].length / PAGE_SIZE) || 1;
    pages[ch] = Math.max(0, Math.min(total - 1, pages[ch] + dir));
    renderTable(ch + '-body', allData[ch], ch);
}

function renderTable(tbodyId, msgs, ch) {
    allData[ch] = msgs;
    const total = Math.ceil(msgs.length / PAGE_SIZE) || 1;
    if (pages[ch] >= total) pages[ch] = total - 1;
    const start = pages[ch] * PAGE_SIZE;
    const pageItems = msgs.slice(start, start + PAGE_SIZE);
    document.getElementById(ch + '-page').textContent = msgs.length > 0 ? (pages[ch]+1) + '/' + total : '0/0';

    const tbody = document.getElementById(tbodyId);
    if (pageItems.length === 0) {
        tbody.innerHTML = '<tr><td colspan="3" class="empty">Chua co du lieu</td></tr>';
        return;
    }
    let html = '';
    window._msgs = window._msgs || {};
    pageItems.forEach((m, i) => {
        const cls = 'clickable';
        const key = ch + '_' + (start + i);
        window._msgs[key] = m;
        html += '<tr class="' + cls + '" onclick="showDetail(&quot;' + key + '&quot;)">' +
            '<td class="mono">' + m.time + '</td>' +
            '<td class="mono">' + m.source + '</td>' +
            '<td class="msg-content">' + m.content.substring(0,120) + '</td></tr>';
    });
    tbody.innerHTML = html;
}

function showDetail(key) {
    const m = window._msgs[key];
    if (!m) return;
    const encSize = m.size + 28;
    const domain = m.channel === 'blatant' ? 'tun.vpnoverdns.com' : 'tun.local';
    const qtype = m.channel === 'blatant' ? 'TXT (16)' : 'A (1)';
    const detected = m.channel === 'blatant' ? '<span style="color:var(--red)">Co — ET Open sid:2018438</span>' : '<span style="color:var(--green)">Khong alert trong lan test</span>';

    document.getElementById('modal-content').innerHTML =
        '<div class="modal-title">' + m.channel.toUpperCase() + ' — ' + m.time + '</div>' +
        '<div class="modal-row"><span class="modal-label">Thoi gian</span><span class="modal-val">' + m.date + ' ' + m.time + '</span></div>' +
        '<div class="modal-row"><span class="modal-label">Nguon</span><span class="modal-val">' + m.source + '</span></div>' +
        '<div class="modal-row"><span class="modal-label">Noi dung</span><span class="modal-val" style="max-width:280px;word-break:break-all;">' + m.content + '</span></div>' +
        '<div class="modal-row"><span class="modal-label">Plaintext size</span><span class="modal-val">' + m.size + ' bytes</span></div>' +
        '<div class="modal-row"><span class="modal-label">Encrypted size</span><span class="modal-val">' + encSize + ' bytes (AES-256-GCM)</span></div>' +
        '<div class="modal-row"><span class="modal-label">Nonce</span><span class="modal-val">12 bytes (random)</span></div>' +
        '<div class="modal-row"><span class="modal-label">Auth tag</span><span class="modal-val">16 bytes (GCM)</span></div>' +
        '<div class="modal-row"><span class="modal-label">DNS domain</span><span class="modal-val">' + domain + '</span></div>' +
        '<div class="modal-row"><span class="modal-label">Query type</span><span class="modal-val">' + qtype + '</span></div>' +
        '<div class="modal-row"><span class="modal-label">Suricata</span><span class="modal-val">' + detected + '</span></div>';
    document.getElementById('modal').classList.add('show');
}

function closeModal() {
    document.getElementById('modal').classList.remove('show');
}

function update() {
    fetch('/api/data')
        .then(r => r.json())
        .then(d => {
            // Filter by date
            let msgs = d.messages;
            if (filterDate) {
                msgs = msgs.filter(m => m.date === filterDate);
            }

            const blatant = msgs.filter(m => m.channel === 'blatant');
            const subdomain = msgs.filter(m => m.channel === 'subdomain');

            setText('s-total', msgs.length);
            setText('s-blatant', blatant.length);
            setText('s-subdomain', subdomain.length);

            updateLog(d.suricata_log || []);

            renderTable('blatant-body', blatant, 'blatant');
            renderTable('subdomain-body', subdomain, 'subdomain');
        })
        .catch(() => {});
}
setNow();
update();
setInterval(update, 2000);
</script>"""


@app.route("/login", methods=["GET", "POST"])
def login():
    err = ""
    if request.method == "POST":
        if request.form.get("password") in DASHBOARD_PASSWORDS:
            session["logged_in"] = True
            return redirect(url_for("dashboard"))
        err = '<p class="login-err">Sai mat khau</p>'
    body = LOGIN_HTML.replace("%%ERR%%", err)
    return PAGE.replace("%%BODY%%", body)


@app.route("/logout")
def logout():
    session.pop("logged_in", None)
    return redirect(url_for("login"))


@app.route("/")
@login_required
def dashboard():
    return PAGE.replace("%%BODY%%", DASHBOARD_HTML)


@app.route("/api/data")
@login_required
def api_data():
    messages = get_received_messages()
    suricata_alerts = get_suricata_alerts()
    suricata_log = get_suricata_log()
    return jsonify(build_dashboard_data(messages, suricata_alerts, suricata_log))


if __name__ == "__main__":
    os.makedirs(RECEIVED_DIR, exist_ok=True)
    print("Dashboard: http://0.0.0.0:8080")
    app.run(host="0.0.0.0", port=8080, debug=False)
