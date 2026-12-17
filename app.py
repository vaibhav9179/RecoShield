import io
import json
import os
import shutil
import time
import zipfile
import pandas as pd
import streamlit as st
import streamlit.components.v1 as components
from PIL import Image
from modules.recovery_controller import RecoveryController

st.set_page_config(
    page_title="RecoShield | Pen Drive & Forensic Recovery",
    page_icon="🛡️",
    layout="wide",
)


def cleanup_old_sessions(max_age_sec=1800):
    now = time.time()
    for folder in ("uploads", "Recovered_Files", "Reports"):
        if not os.path.exists(folder):
            continue
        for item in os.listdir(folder):
            item_path = os.path.join(folder, item)
            try:
                if now - os.path.getmtime(item_path) > max_age_sec:
                    if os.path.isdir(item_path):
                        shutil.rmtree(item_path, ignore_errors=True)
                    else:
                        os.remove(item_path)
            except Exception:
                pass


def check_password():
    expected_pw = os.environ.get("APP_PASSWORD")
    try:
        if "APP_PASSWORD" in st.secrets:
            expected_pw = st.secrets["APP_PASSWORD"]
    except Exception:
        pass

    if not expected_pw:
        return True

    if st.session_state.get("authenticated"):
        return True

    st.title("🔐 RecoShield — Protected Access")
    pw = st.text_input("Enter Access Password:", type="password")
    if st.button("Unlock", type="primary"):
        if pw == expected_pw:
            st.session_state["authenticated"] = True
            st.rerun()
        else:
            st.error("Galat password hai.")
    return False


def build_zip_bytes(records):
    buf = io.BytesIO()
    used = set()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for rec in records:
            fpath = rec.get("File Path")
            fname = rec.get("File Name", "file")
            if not fpath or not os.path.exists(fpath):
                continue
            arcname = fname
            n = 1
            while arcname in used:
                base, ext = os.path.splitext(fname)
                arcname = f"{base}_{n}{ext}"
                n += 1
            used.add(arcname)
            zf.write(fpath, arcname=arcname)
    return buf.getvalue()


if hasattr(st, "dialog"):
    @st.dialog("🖼️ Full Photo Preview", width="large")
    def show_zoom_dialog(fpath, fname, meta_text):
        st.caption(meta_text)
        try:
            st.image(fpath, use_container_width=True)
        except Exception:
            st.error("Image preview load nahi ho paya (Corrupted file).")
        if os.path.exists(fpath):
            with open(fpath, "rb") as f:
                st.download_button(
                    label=f"⬇️ Download {fname}",
                    data=f,
                    file_name=fname,
                    type="primary",
                    use_container_width=True,
                )
else:
    show_zoom_dialog = None


if not check_password():
    st.stop()

cleanup_old_sessions()

if "reset_ver" not in st.session_state:
    st.session_state["reset_ver"] = 0


def reset_all_state():
    last_up = st.session_state.pop("last_uploaded_path", None)
    if last_up and os.path.exists(last_up):
        try:
            uploads_abs = os.path.abspath("uploads")
            if os.path.commonpath([uploads_abs, os.path.abspath(last_up)]) == uploads_abs:
                os.remove(last_up)
        except Exception:
            pass
    for k in ("img_results", "img_label", "zoom_fallback"):
        st.session_state.pop(k, None)
    st.session_state["reset_ver"] += 1
    st.session_state["retest_done_msg"] = True


if st.session_state.pop("retest_done_msg", False):
    st.success("✅ Sab reset ho gaya! Ab naya scan / retest start kar sakte hain.")

st.title("🛡️ RecoShield — Pen Drive & Forensic File Recovery")
st.caption("Direct Pen Drive Scan (via Local Agent) • Forensic Disk Image Analysis • SHA-256 Verification")

# Sidebar Configuration
st.sidebar.header("⚙️ Recovery Configuration")

input_mode = st.sidebar.radio(
    "Select Recovery Source:",
    [
        "🔌 Direct Drive / Pen Drive Scan (No .img needed)",
        "💿 Upload Disk Image (.img/.dd/.raw/.vhd/.zip)",
        "📁 Use Local Image File",
    ],
)

include_hard_drives = False
if input_mode == "🔌 Direct Drive / Pen Drive Scan (No .img needed)":
    include_hard_drives = st.sidebar.checkbox(
        "💽 Include Hard Drives / Partitions (Non-C:)",
        value=False,
        help="Default mein sirf Pen Drives dikhengi; tick karne par D:/External Hard Drives bhi dropdown mein aa jayengi.",
    )
    st.sidebar.link_button(
        "⬇️ Download Windows Agent (.exe)",
        "https://github.com/vaibhav9179/RecoShield/releases/latest/download/RecoShield_Agent.exe",
        use_container_width=True,
    )

st.sidebar.markdown("---")

recovery_method = st.sidebar.selectbox(
    "Recovery Method:",
    [
        "Both",
        "Filesystem Analysis (pytsk3)",
        "Python Signature Carving",
    ],
)

selected_types = st.sidebar.multiselect(
    "Select File Types to Recover:",
    ["JPG", "PNG", "PDF", "TXT"],
    default=["JPG", "PNG", "PDF"],
)

max_scan_mb = 500
if recovery_method in ("Python Signature Carving", "Both"):
    max_scan_mb = st.sidebar.number_input(
        "Carving Scan Limit (MB) — 0 = Full Pen Drive:",
        min_value=0,
        max_value=65536,
        value=500,
        step=100,
    )

st.sidebar.markdown("---")
st.sidebar.subheader("🔐 Integrity Verification (Optional)")
ref_hash_text = st.sidebar.text_area(
    "Paste Reference SHA-256 Hashes (one per line):",
    height=100,
    placeholder="e.g.\n3a7bd3e2360a3d29eea436fcfb7e44c7...",
    key=f"ref_hash_{st.session_state['reset_ver']}",
)

reference_hashes = [
    line.strip().split()[0] for line in ref_hash_text.splitlines() if line.strip()
]


# ==============================================================================
# MODE 1: Direct Pen Drive via Local Agent JS Bridge (0-100% Progress + Zoom + ZIP + Done Reset)
# ==============================================================================
if input_mode == "🔌 Direct Drive / Pen Drive Scan (No .img needed)":
    with st.expander("📖 Pen Drive Scan Kaise Chalayein (3-Click Setup)", expanded=False):
        st.markdown(
            """
1. Left sidebar se **⬇️ Download Windows Agent (.exe)** par click karke `RecoShield_Agent.exe` download karein.
2. Downloaded **`RecoShield_Agent.exe`** par double-click karein aur Admin popup par **Yes** dabayein *(agar Windows SmartScreen aaye toh **More info → Run anyway** chunein)*.
3. Pen drive lagayein, neeche **🔄 Detect Pen Drives** par click karein, drive select karein aur **🚀 Start Pen Drive Scan** daba dein.
            """
        )

    config_json = json.dumps({
        "method": recovery_method,
        "allowed_types": selected_types,
        "max_scan_mb": int(max_scan_mb),
        "reference_hashes": reference_hashes,
        "include_fixed": include_hard_drives,
    }).replace("</", "<\\/")

    bridge_html = r"""
    <!DOCTYPE html>
    <html>
    <head>
      <meta charset="utf-8" />
      <style>
        * { box-sizing: border-box; }
        body {
          font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
          color: #f1f5f9;
          background: transparent;
          margin: 0;
          padding: 4px;
        }
        .card {
          background: #1e293b;
          border: 1px solid #334155;
          border-radius: 10px;
          padding: 16px;
          margin-bottom: 14px;
        }
        .row {
          display: flex;
          gap: 10px;
          align-items: center;
          flex-wrap: wrap;
        }
        .badge {
          display: inline-block;
          padding: 5px 10px;
          border-radius: 999px;
          font-size: 13px;
          font-weight: 600;
        }
        .ok { background: #064e3b; color: #6ee7b7; }
        .warn { background: #78350f; color: #fcd34d; }
        .err { background: #7f1d1d; color: #fca5a5; }
        select, input[type="text"] {
          padding: 10px;
          border-radius: 8px;
          border: 1px solid #475569;
          background: #0f172a;
          color: #f8fafc;
          font-size: 14px;
        }
        select { flex: 1; min-width: 240px; }
        input[type="text"] { font-size: 13px; padding: 7px 11px; }
        button {
          padding: 10px 16px;
          border: none;
          border-radius: 8px;
          font-size: 14px;
          font-weight: 600;
          cursor: pointer;
          transition: opacity 0.15s;
        }
        button:disabled { opacity: 0.6; cursor: not-allowed; }
        .btn-sec { background: #334155; color: #f8fafc; }
        .btn-sec:hover:not(:disabled) { background: #475569; }
        .btn-pri { background: #ef4444; color: #ffffff; width: 100%; margin-top: 12px; font-size: 15px; }
        .btn-pri:hover:not(:disabled) { background: #dc2626; }
        .btn-stop { background: #dc2626; color: #ffffff; padding: 6px 12px; font-size: 12px; }
        .btn-zip { background: #7c3aed; color: #ffffff; padding: 8px 14px; font-size: 13px; }
        .btn-rep { background: #2563eb; color: #ffffff; padding: 8px 14px; font-size: 13px; }
        .btn-dl { background: #0284c7; color: #ffffff; padding: 6px 10px; font-size: 12px; white-space: nowrap; }
        .btn-done { background: #16a34a; color: #ffffff; padding: 9px 18px; font-size: 14px; }
        .btn-done:hover:not(:disabled) { background: #15803d; }
        .done-bar {
          margin-top: 14px;
          padding-top: 14px;
          border-top: 1px solid #334155;
          display: flex;
          justify-content: space-between;
          align-items: center;
          gap: 10px;
          flex-wrap: wrap;
        }

        /* 0-100% Live Progress Panel */
        .live-top {
          display: flex;
          justify-content: space-between;
          align-items: center;
          gap: 10px;
          flex-wrap: wrap;
          margin-bottom: 10px;
        }
        .stage-wrap {
          display: flex;
          align-items: center;
          gap: 8px;
          font-weight: 600;
          font-size: 14px;
          color: #93c5fd;
        }
        .dot {
          width: 10px;
          height: 10px;
          border-radius: 50%;
          background: #38bdf8;
          animation: blink 1.2s infinite;
        }
        @keyframes blink {
          0%, 100% { opacity: 1; }
          50% { opacity: 0.3; }
        }
        .pbar-bg {
          width: 100%;
          height: 18px;
          background: #0f172a;
          border: 1px solid #334155;
          border-radius: 999px;
          overflow: hidden;
          margin-bottom: 6px;
        }
        .pbar-fill {
          height: 100%;
          width: 0%;
          background: linear-gradient(90deg, #2563eb, #38bdf8, #10b981);
          transition: width 0.35s ease;
          border-radius: 999px;
        }
        .pbar-meta {
          display: flex;
          justify-content: space-between;
          font-size: 12px;
          color: #94a3b8;
          margin-bottom: 10px;
        }
        .pct-num { font-weight: 700; color: #38bdf8; font-size: 13px; }
        .found-pill {
          background: #064e3b;
          color: #6ee7b7;
          padding: 4px 11px;
          border-radius: 999px;
          font-size: 12px;
          font-weight: 700;
        }
        .log-box {
          background: #020617;
          border: 1px solid #334155;
          border-radius: 8px;
          padding: 9px 12px;
          height: 125px;
          overflow-y: auto;
          font-family: Consolas, Monaco, monospace;
          font-size: 12px;
          color: #86efac;
          line-height: 1.5;
        }

        /* Metrics, Filter Tabs & Previews */
        .metrics {
          display: grid;
          grid-template-columns: repeat(3, 1fr);
          gap: 12px;
          margin: 14px 0;
        }
        .metric-box {
          background: #0f172a;
          border: 1px solid #334155;
          border-radius: 8px;
          padding: 12px;
        }
        .metric-label { font-size: 12px; color: #94a3b8; }
        .metric-val { font-size: 20px; font-weight: 700; margin-top: 4px; }
        .filter-row {
          display: flex;
          justify-content: space-between;
          align-items: center;
          gap: 10px;
          flex-wrap: wrap;
          margin: 12px 0;
        }
        .tabs { display: flex; gap: 8px; flex-wrap: wrap; }
        .tab-btn {
          background: #0f172a;
          color: #cbd5e1;
          border: 1px solid #334155;
          padding: 6px 12px;
          border-radius: 999px;
          font-size: 12px;
        }
        .tab-btn.active { background: #2563eb; color: #ffffff; border-color: #3b82f6; }
        .table-wrap {
          overflow-x: auto;
          max-height: 460px;
          overflow-y: auto;
          border: 1px solid #334155;
          border-radius: 8px;
        }
        table {
          width: 100%;
          border-collapse: collapse;
          font-size: 13px;
        }
        th, td {
          border-bottom: 1px solid #334155;
          padding: 8px 10px;
          text-align: left;
          vertical-align: middle;
        }
        th { background: #0f172a; color: #cbd5e1; position: sticky; top: 0; z-index: 1; }
        .thumb-box { display: inline-block; cursor: zoom-in; text-align: center; }
        .thumb-img {
          width: 66px;
          height: 66px;
          object-fit: cover;
          border-radius: 6px;
          border: 1px solid #475569;
          display: block;
          transition: transform 0.15s, border-color 0.15s;
        }
        .thumb-box:hover .thumb-img { transform: scale(1.07); border-color: #38bdf8; }
        .tag-ok { display: inline-block; font-size: 10px; padding: 2px 6px; border-radius: 999px; background: #064e3b; color: #6ee7b7; margin-top: 3px; }
        .tag-bad { display: inline-block; font-size: 10px; padding: 2px 6px; border-radius: 999px; background: #7f1d1d; color: #fca5a5; margin-top: 3px; }
        .txt-snip { font-size: 11px; color: #94a3b8; max-width: 180px; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
        .warn-note { background: #451a03; border: 1px solid #92400e; color: #fde68a; padding: 8px 12px; border-radius: 8px; font-size: 12px; margin-bottom: 10px; }

        /* Click-to-Zoom Modal */
        .modal-bg {
          display: none;
          position: fixed;
          inset: 0;
          background: rgba(2, 6, 23, 0.88);
          z-index: 9999;
          align-items: center;
          justify-content: center;
          padding: 16px;
        }
        .modal-bg.open { display: flex; }
        .modal-card {
          background: #0f172a;
          border: 1px solid #475569;
          border-radius: 12px;
          max-width: 90vw;
          max-height: 90vh;
          padding: 14px 16px;
          display: flex;
          flex-direction: column;
          gap: 10px;
        }
        .modal-head { display: flex; justify-content: space-between; align-items: center; gap: 16px; }
        .modal-img { max-width: 82vw; max-height: 70vh; object-fit: contain; border-radius: 8px; background: #020617; }
      </style>
    </head>
    <body>
      <div class="card">
        <div class="row" style="justify-content: space-between; margin-bottom: 12px;">
          <span id="statusBadge" class="badge warn">⏳ Checking Local Agent (127.0.0.1:8765)...</span>
          <button class="btn-sec" onclick="loadDrives()">🔄 Detect Pen Drives</button>
        </div>

        <div class="row">
          <select id="driveSelect">
            <option value="">-- Pen Drive select karein --</option>
          </select>
        </div>

        <button id="scanBtn" class="btn-pri" onclick="startScan()">🚀 Start Pen Drive Scan</button>
        <div id="msgBox" style="margin-top: 10px; font-size: 13px; color: #cbd5e1;"></div>
      </div>

      <div id="livePanel" class="card" style="display:none;">
        <div class="live-top">
          <div class="stage-wrap">
            <span id="liveDot" class="dot"></span>
            <span id="stageText">Starting scan...</span>
          </div>
          <div class="row">
            <span id="foundBadge" class="found-pill">Files Found: 0</span>
            <button id="stopBtn" class="btn-stop" style="display:none;" onclick="cancelScan()">⏹️ Stop Scan</button>
            <button id="doneErrBtn" class="btn-done" style="display:none; padding:6px 12px; font-size:12px;" onclick="resetForRetest()">🔄 Reset &amp; Retest</button>
          </div>
        </div>
        <div class="pbar-bg">
          <div id="pbarFill" class="pbar-fill"></div>
        </div>
        <div class="pbar-meta">
          <span id="detailText">Initializing...</span>
          <span id="pctNum" class="pct-num">0%</span>
        </div>
        <div id="logBox" class="log-box">Waiting for recoverable files...</div>
      </div>

      <div id="resultsArea"></div>

      <!-- Click-to-Zoom Photo Modal -->
      <div id="zoomModal" class="modal-bg" onclick="if(event.target===this) closeZoom()">
        <div class="modal-card">
          <div class="modal-head">
            <strong id="zoomTitle" style="font-size:14px;">Photo Preview</strong>
            <div class="row">
              <button id="zoomDlBtn" class="btn-dl">⬇️ Download</button>
              <button class="btn-sec" style="padding:6px 10px; font-size:12px;" onclick="closeZoom()">✕ Close</button>
            </div>
          </div>
          <img id="zoomImg" class="modal-img" src="" alt="Preview" />
        </div>
      </div>

      <script>
        const AGENT_URL = "http://127.0.0.1:8765";
        const CONFIG = __CONFIG_JSON__;
        let pollTimer = null;
        let activeJobId = null;
        let activeFilter = "ALL";
        let searchQuery = "";

        function esc(s) {
          return String(s || "")
            .replace(/&/g, "&amp;")
            .replace(/</g, "&lt;")
            .replace(/>/g, "&gt;")
            .replace(/"/g, "&quot;")
            .replace(/'/g, "&#39;");
        }

        function triggerBlob(blob, filename) {
          const url = URL.createObjectURL(blob);
          const a = document.createElement("a");
          a.href = url;
          a.download = filename;
          document.body.appendChild(a);
          a.click();
          document.body.removeChild(a);
          URL.revokeObjectURL(url);
        }

        function downloadB64(b64, filename, mime) {
          const bytes = atob(b64);
          const arr = new Uint8Array(bytes.length);
          for (let i = 0; i < bytes.length; i++) arr[i] = bytes.charCodeAt(i);
          triggerBlob(new Blob([arr], { type: mime }), filename);
        }

        async function loadDrives() {
          const badge = document.getElementById("statusBadge");
          const sel = document.getElementById("driveSelect");
          const msg = document.getElementById("msgBox");
          try {
            const url = CONFIG.include_fixed
              ? AGENT_URL + "/drives?include_fixed=1"
              : AGENT_URL + "/drives";
            let res = await fetch(url);
            if (!res.ok && CONFIG.include_fixed) {
              res = await fetch(AGENT_URL + "/drives");
            }
            const data = await res.json();
            if (!data.is_admin) {
              badge.className = "badge err";
              badge.textContent = "⚠️ Agent Connected (Not Admin — Run RecoShield_Agent.exe as Admin!)";
            } else {
              badge.className = "badge ok";
              badge.textContent = "🟢 Local Agent Ready (Admin Mode)";
            }

            sel.innerHTML = "";
            if (data.drives && data.drives.length > 0) {
              data.drives.forEach(d => {
                const opt = document.createElement("option");
                opt.value = d.raw_path;
                opt.textContent = d.label;
                sel.appendChild(opt);
              });
              msg.textContent = "";
            } else {
              const opt = document.createElement("option");
              opt.value = "";
              opt.textContent = "Koi Pen Drive detect nahi hui — Pen drive lagakar Detect dabayein";
              sel.appendChild(opt);
            }
          } catch (e) {
            badge.className = "badge err";
            badge.textContent = "🔴 Local Agent Not Running (Run RecoShield_Agent.exe)";
            sel.innerHTML = '<option value="">-- Pehle sidebar se RecoShield_Agent.exe download karke run karein --</option>';
          }
        }

        async function cancelScan() {
          if (!activeJobId) return;
          const stopBtn = document.getElementById("stopBtn");
          stopBtn.disabled = true;
          stopBtn.textContent = "Stopping...";
          try {
            await fetch(AGENT_URL + "/cancel", {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify({ job_id: activeJobId })
            });
          } catch (e) {}
        }

        async function startScan() {
          const rawPath = document.getElementById("driveSelect").value;
          const msg = document.getElementById("msgBox");
          const btn = document.getElementById("scanBtn");
          const stopBtn = document.getElementById("stopBtn");
          const doneErrBtn = document.getElementById("doneErrBtn");
          const resArea = document.getElementById("resultsArea");
          const livePanel = document.getElementById("livePanel");
          const liveDot = document.getElementById("liveDot");
          const stageText = document.getElementById("stageText");
          const foundBadge = document.getElementById("foundBadge");
          const pbarFill = document.getElementById("pbarFill");
          const pctNum = document.getElementById("pctNum");
          const detailText = document.getElementById("detailText");
          const logBox = document.getElementById("logBox");

          if (!rawPath) {
            msg.style.color = "#fca5a5";
            msg.textContent = "Pehle dropdown se koi Pen Drive select karo.";
            return;
          }
          if (!CONFIG.allowed_types || CONFIG.allowed_types.length === 0) {
            msg.style.color = "#fca5a5";
            msg.textContent = "Sidebar mein kam se kam ek file type (JPG, PNG, PDF, TXT) select karo.";
            return;
          }

          btn.disabled = true;
          btn.textContent = "⏳ Scanning Pen Drive in Read-Only Mode...";
          msg.textContent = "";
          resArea.innerHTML = "";

          livePanel.style.display = "block";
          liveDot.style.display = "inline-block";
          stopBtn.style.display = "inline-block";
          stopBtn.disabled = false;
          stopBtn.textContent = "⏹️ Stop Scan";
          doneErrBtn.style.display = "none";
          stageText.textContent = "Connecting to Local Agent...";
          foundBadge.textContent = "Files Found: 0";
          pbarFill.style.width = "0%";
          pctNum.textContent = "0%";
          detailText.textContent = "Starting read-only drive scan...";
          logBox.textContent = "Watching for recoverable files...";

          try {
            const response = await fetch(AGENT_URL + "/scan", {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify({
                raw_path: rawPath,
                method: CONFIG.method,
                allowed_types: CONFIG.allowed_types,
                max_scan_mb: CONFIG.max_scan_mb,
                reference_hashes: CONFIG.reference_hashes
              })
            });
            const startData = await response.json();
            if (!startData.ok) {
              throw new Error(startData.error || "Scan start nahi ho paya.");
            }

            activeJobId = startData.job_id;
            if (pollTimer) clearInterval(pollTimer);

            pollTimer = setInterval(async () => {
              try {
                const pRes = await fetch(AGENT_URL + "/progress?job_id=" + encodeURIComponent(activeJobId));
                const pData = await pRes.json();
                if (!pData.ok) return;

                const pct = Number(pData.percent || 0);
                stageText.textContent = pData.stage || "Scanning...";
                pbarFill.style.width = pct + "%";
                pctNum.textContent = pct + "%";
                detailText.textContent = pData.detail || "";
                foundBadge.textContent = "Files Found: " + (pData.found_count || 0);

                if (pData.logs && pData.logs.length > 0) {
                  logBox.innerHTML = pData.logs.map(l => "<div>" + esc(l) + "</div>").join("");
                  logBox.scrollTop = logBox.scrollHeight;
                }

                if (pData.status === "done") {
                  clearInterval(pollTimer);
                  pollTimer = null;
                  liveDot.style.display = "none";
                  stopBtn.style.display = "none";
                  doneErrBtn.style.display = "none";
                  pbarFill.style.width = "100%";
                  pctNum.textContent = "100%";
                  stageText.textContent = "✅ " + (pData.stage || "Scan Complete!");
                  btn.disabled = false;
                  btn.textContent = "🚀 Start Pen Drive Scan";
                  msg.style.color = "#6ee7b7";
                  msg.textContent = "✅ Scan Complete! Local Output Folder: " + (pData.result.output_folder || "");
                  activeFilter = "ALL";
                  searchQuery = "";
                  window.__LAST_RESULT = pData.result;
                  renderResults();
                } else if (pData.status === "error") {
                  clearInterval(pollTimer);
                  pollTimer = null;
                  liveDot.style.display = "none";
                  stopBtn.style.display = "none";
                  doneErrBtn.style.display = "inline-block";
                  stageText.textContent = "❌ Scan Failed";
                  msg.style.color = "#fca5a5";
                  msg.textContent = "Error: " + (pData.error || "Scan failed");
                  btn.disabled = false;
                  btn.textContent = "🚀 Start Pen Drive Scan";
                }
              } catch (e) {
                clearInterval(pollTimer);
                pollTimer = null;
                liveDot.style.display = "none";
                stopBtn.style.display = "none";
                doneErrBtn.style.display = "inline-block";
                msg.style.color = "#fca5a5";
                msg.textContent = "Agent se connection toot gaya. Confirm karein ki local_agent.py ya RecoShield_Agent.exe chal raha hai.";
                btn.disabled = false;
                btn.textContent = "🚀 Start Pen Drive Scan";
              }
            }, 450);
          } catch (err) {
            liveDot.style.display = "none";
            stopBtn.style.display = "none";
            doneErrBtn.style.display = "inline-block";
            stageText.textContent = "❌ Error";
            msg.style.color = "#fca5a5";
            msg.textContent = err.message;
            btn.disabled = false;
            btn.textContent = "🚀 Start Pen Drive Scan";
          }
        }

        function setFilter(f) {
          activeFilter = f;
          renderResults();
        }

        function onSearch(val) {
          searchQuery = (val || "").toLowerCase();
          renderResults(true);
        }

        function renderResults(keepFocus = false) {
          const data = window.__LAST_RESULT;
          const resArea = document.getElementById("resultsArea");
          if (!data) return;

          const recs = data.records || [];
          const matched = recs.filter(r => r["Hash Verification"] === "Match").length;
          const photoCount = recs.filter(r => ["JPG", "JPEG", "PNG"].includes((r["File Type"] || "").toUpperCase())).length;
          const docCount = recs.length - photoCount;

          const filtered = recs.filter(r => {
            const t = (r["File Type"] || "").toUpperCase();
            const fn = (r["File Name"] || "").toLowerCase();
            if (searchQuery && !fn.includes(searchQuery)) return false;
            if (activeFilter === "PHOTOS") return ["JPG", "JPEG", "PNG"].includes(t);
            if (activeFilter === "DOCS") return !["JPG", "JPEG", "PNG"].includes(t);
            return true;
          });

          let html = `
            <div class="card">
              <h3 style="margin-top:0;">📊 Recovery Results — ${esc(data.source_label)}</h3>
              <div class="metrics">
                <div class="metric-box">
                  <div class="metric-label">Detected Filesystem</div>
                  <div class="metric-val">${esc(data.filesystem)}</div>
                </div>
                <div class="metric-box">
                  <div class="metric-label">Total Files Recovered</div>
                  <div class="metric-val">${recs.length}</div>
                </div>
                <div class="metric-box">
                  <div class="metric-label">SHA-256 Matches</div>
                  <div class="metric-val">${matched}</div>
                </div>
              </div>
          `;

          if (data.errors && data.errors.length > 0) {
            data.errors.forEach(e => {
              html += `<div class="warn-note">⚠️ ${esc(e)}</div>`;
            });
          }

          html += `<div class="row" style="margin-bottom:12px;">`;
          if (recs.length > 0) {
            html += `<button id="zipBtn" class="btn-zip" onclick="downloadAllZip('${esc(data.job_id)}')">📦 Download All as ZIP (${recs.length})</button>`;
          }
          if (data.csv_b64) {
            html += `<button class="btn-rep" onclick="downloadB64('${data.csv_b64}', 'recoshield_report.csv', 'text/csv')">⬇️ Download CSV Report</button>`;
          }
          if (data.pdf_b64) {
            html += `<button class="btn-rep" onclick="downloadB64('${data.pdf_b64}', 'recoshield_report.pdf', 'application/pdf')">⬇️ Download PDF Report</button>`;
          }
          html += `</div>`;

          if (recs.length > 0) {
            html += `
              <div class="filter-row">
                <div class="tabs">
                  <button class="tab-btn ${activeFilter==='ALL'?'active':''}" onclick="setFilter('ALL')">All (${recs.length})</button>
                  <button class="tab-btn ${activeFilter==='PHOTOS'?'active':''}" onclick="setFilter('PHOTOS')">🖼️ Photos (${photoCount})</button>
                  <button class="tab-btn ${activeFilter==='DOCS'?'active':''}" onclick="setFilter('DOCS')">📄 Documents (${docCount})</button>
                </div>
                <input id="searchInput" type="text" placeholder="🔍 Search filename..." value="${esc(searchQuery)}" oninput="onSearch(this.value)" />
              </div>
              <div class="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th>Preview (Click to Zoom)</th>
                      <th>File Name</th>
                      <th>Type</th>
                      <th>Size</th>
                      <th>Method</th>
                      <th>SHA-256 Hash</th>
                      <th>Verification</th>
                      <th>Action</th>
                    </tr>
                  </thead>
                  <tbody>
            `;
            filtered.forEach(r => {
              const idx = r.idx;
              const ftype = (r["File Type"] || "").toUpperCase();
              let prevHtml = `<span style="font-size:24px;">📄</span>`;

              if (["JPG", "JPEG", "PNG"].includes(ftype)) {
                if (r.thumb_b64 && !r.is_corrupt) {
                  prevHtml = `
                    <div class="thumb-box" onclick="openZoom(${idx})" title="Click to zoom">
                      <img class="thumb-img" src="data:image/jpeg;base64,${r.thumb_b64}" />
                      <span class="tag-ok">🟢 Zoom</span>
                    </div>`;
                } else {
                  prevHtml = `<span style="font-size:22px;">🖼️</span><br><span class="tag-bad">🔴 Corrupt</span>`;
                }
              } else if (ftype === "PDF") {
                prevHtml = `<span style="font-size:24px;">📕</span><br><small style="color:#94a3b8;">PDF</small>`;
              } else if (ftype === "TXT") {
                const snip = r.txt_snippet ? `<div class="txt-snip" title="${esc(r.txt_snippet)}">${esc(r.txt_snippet)}</div>` : "";
                prevHtml = `<span style="font-size:22px;">📝</span>${snip}`;
              }

              const kb = (Number(r["Size (Bytes)"]) / 1024).toFixed(1) + " KB";
              const hashStr = String(r["SHA-256 Hash"] || "");
              html += `
                <tr>
                  <td>${prevHtml}</td>
                  <td><strong>${esc(r["File Name"])}</strong></td>
                  <td>${esc(r["File Type"])}</td>
                  <td>${kb}</td>
                  <td>${esc(r["Recovery Method"])}</td>
                  <td style="font-family:monospace; font-size:11px;" title="${esc(hashStr)}">${esc(hashStr.slice(0, 18))}...</td>
                  <td>${esc(r["Hash Verification"])}</td>
                  <td><button class="btn-dl" onclick="downloadFileByIdx(${idx})">⬇️ Download</button></td>
                </tr>
              `;
            });
            html += `</tbody></table></div>`;
          } else {
            html += `<p style="color:#cbd5e1;">Selected file types ke liye koi recoverable deleted file nahi mili.</p>`;
          }

          html += `
            <div class="done-bar">
              <span style="font-size:12px; color:#94a3b8;">Testing complete? Fresh retest ke liye click karein:</span>
              <button class="btn-done" onclick="resetForRetest()">✅ Done — Reset &amp; Retest</button>
            </div>
          `;
          html += `</div>`;
          resArea.innerHTML = html;

          if (keepFocus) {
            const inp = document.getElementById("searchInput");
            if (inp) {
              inp.focus();
              inp.setSelectionRange(inp.value.length, inp.value.length);
            }
          }
        }

        function openZoom(idx) {
          const data = window.__LAST_RESULT;
          if (!data) return;
          const r = (data.records || []).find(item => item.idx === idx);
          if (!r) return;
          const imgB64 = r.preview_b64 || r.thumb_b64;
          if (!imgB64) return;
          document.getElementById("zoomImg").src = "data:image/jpeg;base64," + imgB64;
          document.getElementById("zoomTitle").textContent = `${r["File Name"]} (${(r["Size (Bytes)"]/1024).toFixed(1)} KB)`;
          document.getElementById("zoomDlBtn").onclick = () => downloadFileByIdx(idx);
          document.getElementById("zoomModal").classList.add("open");
        }

        function closeZoom() {
          document.getElementById("zoomModal").classList.remove("open");
        }

        document.addEventListener("keydown", e => {
          if (e.key === "Escape") closeZoom();
        });

        function downloadFileByIdx(idx) {
          const data = window.__LAST_RESULT;
          if (!data) return;
          const r = (data.records || []).find(item => item.idx === idx);
          if (!r) return;
          downloadFile(data.job_id, idx, r["File Name"]);
        }

        async function downloadFile(jobId, idx, filename) {
          try {
            const res = await fetch(`${AGENT_URL}/file?job_id=${encodeURIComponent(jobId)}&idx=${idx}`);
            if (!res.ok) throw new Error("Download failed");
            const blob = await res.blob();
            triggerBlob(blob, filename);
          } catch (e) {
            alert("File download nahi hui. Confirm karein ki local_agent.py ya RecoShield_Agent.exe chal raha hai.");
          }
        }

        async function downloadAllZip(jobId) {
          const btn = document.getElementById("zipBtn");
          const orig = btn.textContent;
          btn.disabled = true;
          btn.textContent = "⏳ Packing ZIP...";
          try {
            const res = await fetch(`${AGENT_URL}/download_zip?job_id=${encodeURIComponent(jobId)}`);
            if (!res.ok) throw new Error("ZIP failed");
            const blob = await res.blob();
            triggerBlob(blob, `RecoShield_Recovered_${jobId}.zip`);
          } catch (e) {
            alert("ZIP create nahi ho paya.");
          } finally {
            btn.disabled = false;
            btn.textContent = orig;
          }
        }

        async function resetForRetest() {
          if (pollTimer) {
            clearInterval(pollTimer);
            pollTimer = null;
          }
          activeJobId = null;
          activeFilter = "ALL";
          searchQuery = "";
          window.__LAST_RESULT = null;

          closeZoom();
          document.getElementById("livePanel").style.display = "none";
          document.getElementById("stopBtn").style.display = "none";
          document.getElementById("doneErrBtn").style.display = "none";
          document.getElementById("liveDot").style.display = "inline-block";
          document.getElementById("pbarFill").style.width = "0%";
          document.getElementById("pctNum").textContent = "0%";
          document.getElementById("detailText").textContent = "Initializing...";
          document.getElementById("foundBadge").textContent = "Files Found: 0";
          document.getElementById("logBox").textContent = "Waiting for recoverable files...";
          document.getElementById("resultsArea").innerHTML = "";

          const btn = document.getElementById("scanBtn");
          btn.disabled = false;
          btn.textContent = "🚀 Start Pen Drive Scan";

          await loadDrives();
          const badge = document.getElementById("statusBadge");
          const msg = document.getElementById("msgBox");
          if (!badge.classList.contains("err")) {
            msg.style.color = "#6ee7b7";
            msg.textContent = "✅ Sab reset ho gaya! Ab naya scan / retest start kar sakte hain.";
          }
          window.scrollTo({ top: 0, behavior: "smooth" });
        }

        loadDrives();
      </script>
    </body>
    </html>
    """.replace("__CONFIG_JSON__", config_json)

    components.html(bridge_html, height=960, scrolling=True)


# ==============================================================================
# MODE 2: Disk Image Upload / Local File (0-100% Progress + Zoom + ZIP + Done Reset)
# ==============================================================================
else:
    source_path = None
    source_label = None

    if input_mode == "💿 Upload Disk Image (.img/.dd/.raw/.vhd/.zip)":
        uploaded_file = st.sidebar.file_uploader(
            "Upload Disk Image or ZIP",
            type=["img", "dd", "raw", "001", "bin", "vhd", "zip"],
            key=f"uploader_{st.session_state['reset_ver']}",
        )
        if uploaded_file is not None:
            os.makedirs("uploads", exist_ok=True)
            source_path = os.path.join("uploads", uploaded_file.name)
            source_label = uploaded_file.name
            with open(source_path, "wb") as f:
                f.write(uploaded_file.getbuffer())
            st.session_state["last_uploaded_path"] = source_path
            st.sidebar.success(f"Loaded: {uploaded_file.name}")
    else:
        local_imgs = [
            f for f in os.listdir(".")
            if f.lower().endswith((".img", ".dd", ".raw", ".001", ".bin", ".vhd", ".zip"))
        ]
        if local_imgs:
            selected_local = st.sidebar.selectbox("Choose Local Image:", local_imgs)
            source_path = os.path.abspath(selected_local)
            source_label = selected_local
        else:
            st.sidebar.warning("Project folder mein koi local .img/.dd/.raw/.vhd/.zip file nahi mili.")

    start_btn = st.button("🚀 Start Image Recovery", type="primary", use_container_width=True)

    if start_btn:
        if not source_path:
            st.error("Pehle koi disk image (.img/.dd/.raw/.vhd/.zip) upload ya select karo.")
        elif not selected_types:
            st.error("Kam se kam ek file type select karo.")
        else:
            controller = RecoveryController()
            found_logs = []
            progress_bar = st.progress(0, text="0% • Initializing forensic scan...")
            detail_box = st.empty()
            count_box = st.empty()
            log_box = st.empty()

            with st.status(f"Analyzing {source_label}... Please wait.", expanded=True) as status:
                def on_progress(stage=None, found_file=None, percent=None, detail=None, **_):
                    if percent is not None:
                        p = max(0, min(100, int(percent)))
                        lbl = f"{p}% • {stage}" if stage else f"{p}% • Scanning..."
                        progress_bar.progress(p, text=lbl)
                    if stage:
                        status.update(label=stage, state="running")
                    if detail:
                        detail_box.caption(f"⚡ {detail}")
                    if found_file:
                        found_logs.append(found_file)
                        count_box.metric("Files Found (Live)", len(found_logs))
                        log_box.code("\n".join(found_logs[-12:]), language="text")

                try:
                    results = controller.execute_recovery(
                        image_path=source_path,
                        method=recovery_method,
                        reference_hashes=reference_hashes,
                        allowed_types=selected_types,
                        max_scan_mb=int(max_scan_mb),
                        source_label=source_label,
                        progress_callback=on_progress,
                    )
                    progress_bar.progress(100, text="100% • Scan Complete!")
                    status.update(label="✅ Scan Complete!", state="complete", expanded=False)
                    st.session_state["img_results"] = results
                    st.session_state["img_label"] = source_label
                    st.session_state.pop("zoom_fallback", None)
                except Exception as e:
                    status.update(label="❌ Recovery Failed", state="error")
                    st.error(f"Recovery failed: {e}")

    if "img_results" in st.session_state:
        res = st.session_state["img_results"]
        label = st.session_state.get("img_label", "Disk Image")
        records = res["records"]
        st.markdown("---")
        st.subheader(f"📊 Recovery Results — `{label}`")

        for err in res["errors"]:
            st.warning(err)

        matched_count = sum(1 for r in records if r.get("Hash Verification") == "Match")
        col1, col2, col3 = st.columns(3)
        col1.metric("Detected Filesystem", res["filesystem"])
        col2.metric("Total Files Recovered", len(records))
        col3.metric("SHA-256 Verified Matches", matched_count)

        if records:
            rcol0, rcol1, rcol2 = st.columns(3)
            zip_bytes = build_zip_bytes(records)
            rcol0.download_button(
                label=f"📦 Download All as ZIP ({len(records)})",
                data=zip_bytes,
                file_name=f"RecoShield_{os.path.splitext(label)[0]}_recovered.zip",
                mime="application/zip",
                type="primary",
                use_container_width=True,
            )
            if res.get("csv_report") and os.path.exists(res["csv_report"]):
                with open(res["csv_report"], "rb") as f:
                    rcol1.download_button(
                        label="⬇️ Download CSV Report",
                        data=f,
                        file_name=os.path.basename(res["csv_report"]),
                        mime="text/csv",
                        use_container_width=True,
                    )
            if res.get("pdf_report") and os.path.exists(res["pdf_report"]):
                with open(res["pdf_report"], "rb") as f:
                    rcol2.download_button(
                        label="⬇️ Download PDF Report",
                        data=f,
                        file_name=os.path.basename(res["pdf_report"]),
                        mime="application/pdf",
                        use_container_width=True,
                    )

            df = pd.DataFrame(records)
            st.dataframe(
                df[["File Name", "File Type", "Size (Bytes)", "Recovery Method", "SHA-256 Hash", "Hash Verification"]],
                use_container_width=True,
            )

            if show_zoom_dialog is None and st.session_state.get("zoom_fallback"):
                zf_path, zf_name = st.session_state["zoom_fallback"]
                with st.container(border=True):
                    z1, z2 = st.columns([5, 1])
                    z1.markdown(f"### 🔍 Full Preview: `{zf_name}`")
                    if z2.button("✕ Close", use_container_width=True):
                        st.session_state.pop("zoom_fallback", None)
                        st.rerun()
                    st.image(zf_path, use_container_width=True)

            st.subheader("🖼️ Recovered Files Preview & Download")
            fcol1, fcol2 = st.columns([2, 1])
            cat_filter = fcol1.radio(
                "Filter Recovered Files:",
                ["All", "🖼️ Photos (JPG/PNG)", "📄 Documents (PDF/TXT)"],
                horizontal=True,
                label_visibility="collapsed",
                key=f"cat_{st.session_state['reset_ver']}",
            )
            search_txt = fcol2.text_input(
                "Search filename:",
                placeholder="🔍 Search filename...",
                label_visibility="collapsed",
                key=f"search_{st.session_state['reset_ver']}",
            ).strip().lower()

            for idx, rec in enumerate(records):
                fpath = rec["File Path"]
                fname = rec["File Name"]
                fsize_kb = round(rec.get("Size (Bytes)", 0) / 1024, 1)
                ext = os.path.splitext(fname)[1].lower()
                is_img = ext in (".jpg", ".jpeg", ".png")

                if search_txt and search_txt not in fname.lower():
                    continue
                if cat_filter == "🖼️ Photos (JPG/PNG)" and not is_img:
                    continue
                if cat_filter == "📄 Documents (PDF/TXT)" and is_img:
                    continue
                if not os.path.exists(fpath):
                    continue

                with st.container(border=True):
                    col_img, col_info, col_btn = st.columns([1.3, 3.4, 1.5], vertical_alignment="center")
                    img_healthy = False

                    with col_img:
                        if is_img:
                            try:
                                img = Image.open(fpath)
                                img.thumbnail((160, 160))
                                st.image(img, use_container_width=True)
                                status_txt = "🟢 Healthy image • Preview ready"
                                img_healthy = True
                            except Exception:
                                st.markdown("### 🖼️\n*(Corrupted)*")
                                status_txt = "🔴 Corrupted / Partial image"
                        elif ext == ".pdf":
                            st.markdown("### 📕 PDF")
                            status_txt = "📄 PDF Document"
                        else:
                            st.markdown("### 📝 TXT")
                            status_txt = "📄 Text File"

                    with col_info:
                        st.markdown(f"**{fname}**")
                        st.caption(f"{fsize_kb} KB • {rec.get('File Type', '')} • {rec.get('Recovery Method', '')}")
                        st.markdown(status_txt)
                        if ext == ".txt":
                            try:
                                with open(fpath, "r", encoding="utf-8", errors="ignore") as tf:
                                    snippet = tf.read(180).strip()
                                if snippet:
                                    st.code(snippet, language="text")
                            except Exception:
                                pass

                    with col_btn:
                        if img_healthy:
                            if st.button("🔍 Zoom", key=f"zoom_{idx}_{fname}", use_container_width=True):
                                meta = f"{fname} • {fsize_kb} KB • {rec.get('Recovery Method', '')}"
                                if show_zoom_dialog is not None:
                                    show_zoom_dialog(fpath, fname, meta)
                                else:
                                    st.session_state["zoom_fallback"] = (fpath, fname)
                                    st.rerun()

                        with open(fpath, "rb") as f:
                            st.download_button(
                                label="⬇️ Download",
                                data=f,
                                file_name=fname,
                                key=f"dl_{idx}",
                                type="primary",
                                use_container_width=True,
                            )
        else:
            st.info("Selected file types ke liye koi recoverable deleted file nahi mili.")

        st.markdown("---")
        if st.button(
            "✅ Done — Reset & Retest",
            type="primary",
            use_container_width=True,
            key="done_retest_img",
        ):
            reset_all_state()
            st.rerun()