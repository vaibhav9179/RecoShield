import json
import os
import pandas as pd
import streamlit as st
import streamlit.components.v1 as components
from PIL import Image
from modules.recovery_controller import RecoveryController

st.set_page_config(
    page_title="RecoShield — Forensic Data Recovery",
    page_icon="🛡️",
    layout="wide",
)


# 1. Optional Password Security Gate (Active when APP_PASSWORD is set in Secrets/Env)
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

    st.title("🛡️ RecoShield — Access Verification")
    pw = st.text_input("🔐 Enter RecoShield Access Password:", type="password")
    if st.button("Unlock", type="primary"):
        if pw == expected_pw:
            st.session_state["authenticated"] = True
            st.rerun()
        else:
            st.error("Galat password hai.")
    return False


if not check_password():
    st.stop()


# Header
st.title("🛡️ RecoShield — Digital Forensic File Recovery")
st.caption("Read-only Pen Drive & Disk Image Recovery • pytsk3 Metadata Analysis • Python Signature Carving • SHA-256 Verification")

# Sidebar Configuration
st.sidebar.header("⚙️ Recovery Settings")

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
    if os.path.exists("local_agent.py"):
        with open("local_agent.py", "rb") as ag_f:
            st.sidebar.download_button(
                label="⬇️ Download local_agent.py",
                data=ag_f,
                file_name="local_agent.py",
                mime="text/x-python",
                use_container_width=True,
            )

st.sidebar.markdown("---")

recovery_method = st.sidebar.radio(
    "Recovery Method:",
    [
        "Both",
        "Filesystem Analysis (pytsk3)",
        "Python Signature Carving",
    ],
)

selected_types = st.sidebar.multiselect(
    "File Types to Recover:",
    options=["JPG", "PNG", "PDF", "TXT"],
    default=["JPG", "PNG", "PDF", "TXT"],
)

max_scan_mb = st.sidebar.number_input(
    "Max Carving Scan Limit (MB, 0 = Full Drive):",
    min_value=0,
    max_value=65536,
    value=500,
    step=100,
    help="Fast demo ke liye 500 MB rakhein; poori drive carve karne ke liye 0 set karein.",
)

ref_hash_text = st.sidebar.text_area(
    "Reference SHA-256 Hashes (Optional, 1 per line):",
    height=90,
    placeholder="Paste original SHA-256 hashes here to verify integrity...",
)
reference_hashes = [line.strip() for line in ref_hash_text.splitlines() if line.strip()]


# ==============================================================================
# MODE 1: DIRECT DRIVE / PEN DRIVE SCAN (LIVE JS BRIDGE + PHOTO PREVIEW)
# ==============================================================================
if input_mode == "🔌 Direct Drive / Pen Drive Scan (No .img needed)":
    st.info(
        "💡 **Step 1:** PowerShell ko **Run as Administrator** se open karke `python local_agent.py` chalayein. "
        "**Step 2:** Neeche **🔄 Detect Drives** par click karein aur scan start karein."
    )

    config_json = json.dumps({
        "method": recovery_method,
        "allowed_types": selected_types,
        "max_scan_mb": int(max_scan_mb),
        "reference_hashes": reference_hashes,
        "include_fixed": include_hard_drives,
    })

    bridge_html = """<!DOCTYPE html>
<html>
<head>
<meta charset="utf-8" />
<style>
  * { box-sizing: border-box; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; }
  body { margin: 0; padding: 4px; background: transparent; color: #e2e8f0; }
  .card {
    background: #0f172a;
    border: 1px solid #334155;
    border-radius: 12px;
    padding: 16px 18px;
    margin-bottom: 14px;
  }
  .row { display: flex; gap: 10px; align-items: center; flex-wrap: wrap; }
  .status-badge {
    display: inline-block;
    padding: 5px 12px;
    border-radius: 999px;
    font-size: 13px;
    font-weight: 600;
    background: #1e293b;
    color: #cbd5e1;
  }
  .status-ok { background: #064e3b; color: #6ee7b7; }
  .status-warn { background: #78350f; color: #fde68a; }
  .status-err { background: #7f1d1d; color: #fca5a5; }
  select {
    flex: 1;
    min-width: 240px;
    padding: 10px 12px;
    border-radius: 8px;
    border: 1px solid #475569;
    background: #1e293b;
    color: #f8fafc;
    font-size: 14px;
  }
  button {
    padding: 10px 16px;
    border: none;
    border-radius: 8px;
    font-size: 14px;
    font-weight: 600;
    cursor: pointer;
    transition: opacity 0.15s;
  }
  button:disabled { opacity: 0.55; cursor: not-allowed; }
  .btn-secondary { background: #334155; color: #f8fafc; }
  .btn-primary { background: #2563eb; color: #ffffff; }
  .btn-green { background: #059669; color: #ffffff; padding: 7px 12px; font-size: 12px; }
  .btn-sm { background: #1d4ed8; color: #ffffff; padding: 6px 10px; font-size: 12px; white-space: nowrap; }
  #msgBox { margin-top: 10px; font-size: 13px; color: #94a3b8; }

  /* Live Stage + Found Files Panel */
  .live-header {
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: 10px;
    flex-wrap: wrap;
    margin-bottom: 10px;
  }
  .stage-pill {
    display: flex;
    align-items: center;
    gap: 9px;
    font-size: 14px;
    font-weight: 600;
    color: #93c5fd;
  }
  .pulse-dot {
    width: 10px;
    height: 10px;
    border-radius: 50%;
    background: #38bdf8;
    animation: pulse 1.2s infinite;
  }
  @keyframes pulse {
    0%, 100% { opacity: 1; transform: scale(1); }
    50% { opacity: 0.35; transform: scale(0.8); }
  }
  .count-badge {
    background: #064e3b;
    color: #6ee7b7;
    padding: 5px 12px;
    border-radius: 999px;
    font-size: 13px;
    font-weight: 700;
  }
  .log-box {
    background: #020617;
    border: 1px solid #334155;
    border-radius: 8px;
    padding: 10px 12px;
    height: 140px;
    overflow-y: auto;
    font-family: Consolas, Monaco, monospace;
    font-size: 12px;
    color: #86efac;
    line-height: 1.55;
  }

  /* Final Results Table */
  .metrics { display: grid; grid-template-columns: repeat(auto-fit, minmax(160px, 1fr)); gap: 10px; margin-bottom: 14px; }
  .metric-box { background: #1e293b; border-radius: 8px; padding: 10px 12px; }
  .metric-label { font-size: 11px; color: #94a3b8; text-transform: uppercase; }
  .metric-val { font-size: 18px; font-weight: 700; color: #f8fafc; margin-top: 3px; }
  .table-wrap { overflow-x: auto; max-height: 440px; overflow-y: auto; border: 1px solid #334155; border-radius: 8px; }
  table { width: 100%; border-collapse: collapse; font-size: 12px; }
  th, td { padding: 8px 10px; border-bottom: 1px solid #1e293b; text-align: left; vertical-align: middle; }
  th { background: #1e293b; color: #cbd5e1; position: sticky; top: 0; z-index: 1; }
  .hash-cell { font-family: Consolas, monospace; font-size: 11px; color: #94a3b8; }
  .warn-box { background: #451a03; border: 1px solid #92400e; color: #fde68a; padding: 8px 12px; border-radius: 8px; font-size: 12px; margin-bottom: 10px; }
  .thumb-img {
    width: 64px;
    height: 64px;
    object-fit: cover;
    border-radius: 6px;
    border: 1px solid #334155;
    display: block;
  }
</style>
</head>
<body>
  <div class="card">
    <div class="row" style="justify-content: space-between; margin-bottom: 12px;">
      <span id="agentBadge" class="status-badge">Checking Local Agent...</span>
      <button class="btn-secondary" onclick="loadDrives()">🔄 Detect Drives</button>
    </div>
    <div class="row">
      <select id="driveSelect">
        <option value="">-- Click 'Detect Drives' to load connected drives --</option>
      </select>
      <button id="scanBtn" class="btn-primary" onclick="startScan()">🚀 Start Drive Scan</button>
    </div>
    <div id="msgBox"></div>
  </div>

  <div id="livePanel" class="card" style="display:none;">
    <div class="live-header">
      <div class="stage-pill">
        <span id="pulseDot" class="pulse-dot"></span>
        <span id="stageText">Starting scan...</span>
      </div>
      <span id="foundBadge" class="count-badge">Files Found: 0</span>
    </div>
    <div id="logBox" class="log-box">Waiting for recoverable files...</div>
  </div>

  <div id="resultsArea"></div>

<script>
const AGENT_URL = "http://127.0.0.1:8765";
const CONFIG = __CONFIG_JSON__;
let pollTimer = null;

function escapeHtml(str) {
  return String(str)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function downloadB64(b64Data, filename, mimeType) {
  const bytes = atob(b64Data);
  const arr = new Uint8Array(bytes.length);
  for (let i = 0; i < bytes.length; i++) arr[i] = bytes.charCodeAt(i);
  const blob = new Blob([arr], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
}

async function loadDrives() {
  const badge = document.getElementById("agentBadge");
  const select = document.getElementById("driveSelect");
  const msg = document.getElementById("msgBox");

  badge.className = "status-badge";
  badge.textContent = "Connecting to 127.0.0.1:8765...";
  msg.textContent = "";

  try {
    const res = await fetch(AGENT_URL + "/drives?include_fixed=" + (CONFIG.include_fixed ? "1" : "0"));
    const data = await res.json();

    if (data.is_admin) {
      badge.className = "status-badge status-ok";
      badge.textContent = "🟢 Local Agent Ready (Admin Mode)";
    } else {
      badge.className = "status-badge status-warn";
      badge.textContent = "🟡 Agent Running (Not Admin — Restart PowerShell as Admin!)";
    }

    select.innerHTML = "";
    if (!data.drives || data.drives.length === 0) {
      select.innerHTML = '<option value="">No Pen Drives detected (Plug in USB & click Detect)</option>';
      msg.style.color = "#fde68a";
      msg.textContent = "Koi Pen Drive nahi mili. Agar Hard Drive scan karni ho toh sidebar mein 'Include Hard Drives' tick karein.";
      return;
    }

    data.drives.forEach(d => {
      const opt = document.createElement("option");
      opt.value = d.raw_path;
      opt.textContent = d.label;
      select.appendChild(opt);
    });
    msg.style.color = "#86efac";
    msg.textContent = data.drives.length + " drive(s) ready for read-only scan.";
  } catch (err) {
    badge.className = "status-badge status-err";
    badge.textContent = "🔴 Local Agent Not Running";
    select.innerHTML = '<option value="">Start local_agent.py first</option>';
    msg.style.color = "#fca5a5";
    msg.textContent = "local_agent.py se connection nahi hua. Admin PowerShell mein 'python local_agent.py' chalayein.";
  }
}

async function startScan() {
  const rawPath = document.getElementById("driveSelect").value;
  const msg = document.getElementById("msgBox");
  const btn = document.getElementById("scanBtn");
  const resArea = document.getElementById("resultsArea");
  const livePanel = document.getElementById("livePanel");
  const stageText = document.getElementById("stageText");
  const foundBadge = document.getElementById("foundBadge");
  const logBox = document.getElementById("logBox");
  const pulseDot = document.getElementById("pulseDot");

  if (!rawPath) {
    msg.style.color = "#fca5a5";
    msg.textContent = "Pehle dropdown se koi drive select karein.";
    return;
  }

  btn.disabled = true;
  btn.textContent = "⏳ Scanning...";
  msg.textContent = "";
  resArea.innerHTML = "";

  livePanel.style.display = "block";
  pulseDot.style.display = "inline-block";
  stageText.textContent = "Connecting to Local Agent...";
  foundBadge.textContent = "Files Found: 0";
  logBox.textContent = "Scan started. Watching for recoverable files...";

  try {
    const startRes = await fetch(AGENT_URL + "/scan", {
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
    const startData = await startRes.json();
    if (!startData.ok) {
      throw new Error(startData.error || "Scan start nahi ho paya.");
    }

    const jobId = startData.job_id;
    if (pollTimer) clearInterval(pollTimer);

    pollTimer = setInterval(async () => {
      try {
        const pRes = await fetch(AGENT_URL + "/progress?job_id=" + encodeURIComponent(jobId));
        const pData = await pRes.json();
        if (!pData.ok) return;

        stageText.textContent = pData.stage;
        foundBadge.textContent = "Files Found: " + pData.found_count;

        if (pData.logs && pData.logs.length > 0) {
          logBox.innerHTML = pData.logs.map(l => "<div>" + escapeHtml(l) + "</div>").join("");
          logBox.scrollTop = logBox.scrollHeight;
        }

        if (pData.status === "done") {
          clearInterval(pollTimer);
          pulseDot.style.display = "none";
          stageText.textContent = "✅ Scan Complete!";
          btn.disabled = false;
          btn.textContent = "🚀 Start Drive Scan";
          renderFinalResults(pData.result);
        } else if (pData.status === "error") {
          clearInterval(pollTimer);
          pulseDot.style.display = "none";
          stageText.textContent = "❌ Scan Failed";
          msg.style.color = "#fca5a5";
          msg.textContent = "Error: " + pData.error;
          btn.disabled = false;
          btn.textContent = "🚀 Start Drive Scan";
        }
      } catch (e) {
        clearInterval(pollTimer);
        pulseDot.style.display = "none";
        msg.style.color = "#fca5a5";
        msg.textContent = "Local Agent se connection toot gaya.";
        btn.disabled = false;
        btn.textContent = "🚀 Start Drive Scan";
      }
    }, 500);
  } catch (err) {
    pulseDot.style.display = "none";
    stageText.textContent = "❌ Error";
    msg.style.color = "#fca5a5";
    msg.textContent = err.message;
    btn.disabled = false;
    btn.textContent = "🚀 Start Drive Scan";
  }
}

function renderFinalResults(res) {
  const area = document.getElementById("resultsArea");
  if (!res) return;

  const recs = res.records || [];
  let html = '<div class="card">';
  html += '<div class="metrics">';
  html += `<div class="metric-box"><div class="metric-label">Source</div><div class="metric-val" style="font-size:14px;">${escapeHtml(res.source_label)}</div></div>`;
  html += `<div class="metric-box"><div class="metric-label">Filesystem</div><div class="metric-val">${escapeHtml(res.filesystem)}</div></div>`;
  html += `<div class="metric-box"><div class="metric-label">Files Recovered</div><div class="metric-val">${recs.length}</div></div>`;
  html += '</div>';

  if (res.output_folder) {
    html += `<div style="font-size:12px; color:#94a3b8; margin-bottom:10px;">📁 Saved locally at: <code>${escapeHtml(res.output_folder)}</code></div>`;
  }

  if (res.errors && res.errors.length > 0) {
    res.errors.forEach(e => {
      html += `<div class="warn-box">⚠️ ${escapeHtml(e)}</div>`;
    });
  }

  html += '<div class="row" style="margin-bottom:12px;">';
  if (res.csv_b64) {
    html += `<button class="btn-green" onclick="downloadB64('${res.csv_b64}', 'recoshield_report.csv', 'text/csv')">⬇️ Download CSV Report</button>`;
  }
  if (res.pdf_b64) {
    html += `<button class="btn-green" onclick="downloadB64('${res.pdf_b64}', 'recoshield_report.pdf', 'application/pdf')">⬇️ Download PDF Report</button>`;
  }
  html += '</div>';

  if (recs.length === 0) {
    html += '<div style="color:#fde68a; font-size:13px;">Koi recoverable file nahi mili (Try increasing Scan Limit or changing method).</div>';
  } else {
    html += '<div class="table-wrap"><table><thead><tr>';
    html += '<th>Preview</th><th>File Name</th><th>Type</th><th>Size (B)</th><th>Method</th><th>SHA-256</th><th>Hash Check</th><th>Download</th>';
    html += '</tr></thead><tbody>';

    recs.forEach((r, idx) => {
      const fname = (r["File Name"] || "").toLowerCase();
      let previewCell = '<span style="font-size:22px;">📄</span>';

      if (r.file_b64 && (fname.endsWith(".jpg") || fname.endsWith(".jpeg") || fname.endsWith(".png"))) {
        const mime = fname.endsWith(".png") ? "image/png" : "image/jpeg";
        previewCell = `<img class="thumb-img" src="data:${mime};base64,${r.file_b64}" onerror="this.outerHTML='🖼️ <small style=color:#fca5a5>Corrupt</small>'" />`;
      } else if (fname.endsWith(".pdf")) {
        previewCell = '<span style="font-size:22px;">📕</span>';
      }

      const dlBtn = r.file_b64
        ? `<button class="btn-sm" onclick="downloadRecovered(${idx})">⬇️ Download</button>`
        : '<span style="color:#64748b;">In Folder</span>';

      html += `<tr>
        <td>${previewCell}</td>
        <td>${escapeHtml(r["File Name"])}</td>
        <td>${escapeHtml(r["File Type"])}</td>
        <td>${Number(r["Size (Bytes)"]).toLocaleString()}</td>
        <td>${escapeHtml(r["Recovery Method"])}</td>
        <td class="hash-cell" title="${escapeHtml(r["SHA-256 Hash"])}">${escapeHtml(r["SHA-256 Hash"].slice(0, 18))}...</td>
        <td>${escapeHtml(r["Hash Verification"])}</td>
        <td>${dlBtn}</td>
      </tr>`;
    });
    html += '</tbody></table></div>';
  }

  html += '</div>';
  area.innerHTML = html;
  window.__LAST_RECORDS = recs;
}

function downloadRecovered(idx) {
  const r = (window.__LAST_RECORDS || [])[idx];
  if (!r || !r.file_b64) return;
  downloadB64(r.file_b64, r["File Name"], "application/octet-stream");
}

loadDrives();
</script>
</body>
</html>"""

    bridge_html = bridge_html.replace("__CONFIG_JSON__", config_json)
    components.html(bridge_html, height=880, scrolling=True)


# ==============================================================================
# MODE 2 & 3: UPLOAD DISK IMAGE / LOCAL IMAGE FILE (STREAMLIT LIVE STATUS + PREVIEW)
# ==============================================================================
else:
    source_path = None
    source_label = None

    if input_mode == "💿 Upload Disk Image (.img/.dd/.raw/.vhd/.zip)":
        uploaded_file = st.sidebar.file_uploader(
            "Upload Disk Image or ZIP",
            type=["img", "dd", "raw", "001", "bin", "vhd", "zip"],
        )
        if uploaded_file is not None:
            os.makedirs("uploads", exist_ok=True)
            source_path = os.path.join("uploads", uploaded_file.name)
            source_label = uploaded_file.name
            with open(source_path, "wb") as f:
                f.write(uploaded_file.getbuffer())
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

    if st.button("🚀 Start Forensic Recovery", type="primary", disabled=(source_path is None)):
        controller = RecoveryController()
        found_logs = []
        count_box = st.empty()
        log_box = st.empty()

        with st.status(f"Starting scan on {source_label}...", expanded=True) as status:
            def on_progress(stage=None, found_file=None):
                if stage:
                    status.update(label=stage, state="running")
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
                status.update(label="✅ Scan Complete!", state="complete", expanded=False)
                st.session_state["img_results"] = results
                st.session_state["img_label"] = source_label
            except Exception as e:
                status.update(label="❌ Recovery Failed", state="error")
                st.error(f"Recovery failed: {e}")

    # Display Saved Results
    if "img_results" in st.session_state:
        res = st.session_state["img_results"]
        label = st.session_state.get("img_label", "Disk Image")
        records = res.get("records", [])

        st.markdown("---")
        c1, c2, c3 = st.columns(3)
        c1.metric("Source Image", label)
        c2.metric("Detected Filesystem", res.get("filesystem", "Unknown"))
        c3.metric("Recovered Files", len(records))

        for err in res.get("errors", []):
            st.warning(err)

        col_csv, col_pdf = st.columns(2)
        if res.get("csv_report") and os.path.exists(res["csv_report"]):
            with open(res["csv_report"], "rb") as cf:
                col_csv.download_button(
                    "⬇️ Download CSV Report",
                    data=cf,
                    file_name=os.path.basename(res["csv_report"]),
                    mime="text/csv",
                    use_container_width=True,
                )
        if res.get("pdf_report") and os.path.exists(res["pdf_report"]):
            with open(res["pdf_report"], "rb") as pf:
                col_pdf.download_button(
                    "⬇️ Download PDF Report",
                    data=pf,
                    file_name=os.path.basename(res["pdf_report"]),
                    mime="application/pdf",
                    use_container_width=True,
                )

        if records:
            df = pd.DataFrame(records)
            display_cols = [
                "File Name",
                "File Type",
                "Size (Bytes)",
                "Recovery Method",
                "SHA-256 Hash",
                "Hash Verification",
            ]
            st.dataframe(df[[c for c in display_cols if c in df.columns]], use_container_width=True)

            # Card-Style Visual Preview & Direct Download Section
            st.subheader("🖼️ Recovered Files Preview & Download")
            for idx, rec in enumerate(records):
                fpath = rec.get("File Path")
                fname = rec.get("File Name", "unknown")
                fsize_kb = round(rec.get("Size (Bytes)", 0) / 1024, 1)
                ext = os.path.splitext(fname)[1].lower()

                if not fpath or not os.path.exists(fpath):
                    continue

                with st.container(border=True):
                    col_img, col_info, col_btn = st.columns([1.2, 3.5, 1.3], vertical_alignment="center")

                    # Left: Photo Thumbnail ya File Icon
                    with col_img:
                        if ext in [".jpg", ".jpeg", ".png"]:
                            try:
                                img = Image.open(fpath)
                                img.thumbnail((150, 150))
                                st.image(img, use_container_width=True)
                                status_txt = "🟢 Preview available"
                            except Exception:
                                st.markdown("### 🖼️\n*(Corrupted)*")
                                status_txt = "🔴 Corrupted image"
                        elif ext == ".pdf":
                            st.markdown("### 📕 PDF")
                            status_txt = "📄 Document file"
                        else:
                            st.markdown("### 📄 TXT")
                            status_txt = "📝 Text file"

                    # Middle: File Details
                    with col_info:
                        st.markdown(f"**{fname}**")
                        st.caption(f"{fsize_kb} KB • {rec.get('File Type', '')} • {rec.get('Recovery Method', '')}")
                        st.markdown(status_txt)

                    # Right: Direct Download Button
                    with col_btn:
                        with open(fpath, "rb") as rf:
                            st.download_button(
                                label="⬇️ Download",
                                data=rf,
                                file_name=fname,
                                key=f"dl_img_{idx}_{fname}",
                                type="primary",
                                use_container_width=True,
                            )
        else:
            st.info("Is image mein selected filters ke hisaab se koi recoverable file nahi mili.")