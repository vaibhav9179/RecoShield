import json
import os
import shutil
import time
import pandas as pd
import streamlit as st
import streamlit.components.v1 as components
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


if not check_password():
    st.stop()

cleanup_old_sessions()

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
    if os.path.exists("local_agent.py"):
        with open("local_agent.py", "rb") as ag_f:
            st.sidebar.download_button(
                label="⬇️ Download local_agent.py",
                data=ag_f,
                file_name="local_agent.py",
                mime="text/x-python",
                use_container_width=True,
                help="Kisi bhi Windows PC par Pen Drive scan karne ke liye is file ko Admin PowerShell mein run karein.",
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
)

reference_hashes = [
    line.strip().split()[0] for line in ref_hash_text.splitlines() if line.strip()
]

# MODE 1: Direct Pen Drive via Local Agent JS Bridge (Works on Live Website + Localhost)
if input_mode == "🔌 Direct Drive / Pen Drive Scan (No .img needed)":
    with st.expander("📖 Pen Drive Scan Kaise Chalayein (1-Minute Setup)", expanded=False):
        st.markdown(
            """
            1. Left sidebar se **`local_agent.py`** download karein (ya apne `C:\\RecoShield` folder mein use karein).
            2. Windows mein **PowerShell** ko **Run as Administrator** se kholein aur run karein:
               ```powershell
               python local_agent.py
               ```
               *(Agar required libraries nahi hain toh ek baar `pip install pytsk3 psutil Pillow reportlab` chala lein.)*
            3. Pen drive lagayein aur neeche **🔄 Detect Pen Drives** par click karein.
            """
        )

    config_json = json.dumps({
        "method": recovery_method,
        "allowed_types": selected_types,
        "max_scan_mb": int(max_scan_mb),
        "reference_hashes": reference_hashes,
        "include_fixed": include_hard_drives,
    })

    bridge_html = """
    <!DOCTYPE html>
    <html>
    <head>
      <style>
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
        select {
          flex: 1;
          min-width: 240px;
          padding: 10px;
          border-radius: 8px;
          border: 1px solid #475569;
          background: #0f172a;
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
        }
        .btn-sec { background: #334155; color: #f8fafc; }
        .btn-sec:hover { background: #475569; }
        .btn-pri { background: #ef4444; color: #ffffff; width: 100%; margin-top: 12px; font-size: 15px; }
        .btn-pri:hover { background: #dc2626; }
        .btn-pri:disabled { background: #64748b; cursor: not-allowed; }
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
        table {
          width: 100%;
          border-collapse: collapse;
          margin-top: 10px;
          font-size: 13px;
        }
        th, td {
          border: 1px solid #334155;
          padding: 8px;
          text-align: left;
        }
        th { background: #0f172a; color: #cbd5e1; }
        a.dl-link {
          color: #38bdf8;
          text-decoration: none;
          font-weight: 600;
        }
        .rep-btns { display: flex; gap: 10px; margin-top: 12px; }
        .rep-btns a {
          background: #2563eb;
          color: white;
          padding: 8px 14px;
          border-radius: 6px;
          text-decoration: none;
          font-size: 13px;
          font-weight: 600;
        }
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

      <div id="resultsArea"></div>

      <script>
        const AGENT_URL = "http://127.0.0.1:8765";
        const CONFIG = __CONFIG_JSON__;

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
              badge.textContent = "⚠️ Agent Connected (Not Admin — Restart PowerShell as Admin!)";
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
            badge.textContent = "🔴 Local Agent Not Running (Start python local_agent.py)";
            sel.innerHTML = '<option value="">-- Pehle Admin PowerShell mein local_agent.py chalayein --</option>';
          }
        }

        function b64ToHref(b64, mime) {
          return "data:" + mime + ";base64," + b64;
        }

        async function startScan() {
          const rawPath = document.getElementById("driveSelect").value;
          const msg = document.getElementById("msgBox");
          const btn = document.getElementById("scanBtn");
          const resArea = document.getElementById("resultsArea");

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
          btn.textContent = "⏳ Scanning Pen Drive in Read-Only Mode... Please wait...";
          msg.style.color = "#93c5fd";
          msg.textContent = "Scanning chal rahi hai. Badi pen drive par kuch second lag sakte hain...";
          resArea.innerHTML = "";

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
            const data = await response.json();
            if (!data.ok) {
              msg.style.color = "#fca5a5";
              msg.textContent = "Error: " + (data.error || "Scan failed");
              return;
            }

            msg.style.color = "#6ee7b7";
            msg.textContent = "✅ Scan Complete! Local Output Folder: " + data.output_folder;

            const recs = data.records || [];
            const matched = recs.filter(r => r["Hash Verification"] === "Match").length;

            let html = `
              <div class="card">
                <h3 style="margin-top:0;">📊 Recovery Results — ${data.source_label}</h3>
                <div class="metrics">
                  <div class="metric-box">
                    <div class="metric-label">Detected Filesystem</div>
                    <div class="metric-val">${data.filesystem}</div>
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

            if (data.csv_b64 || data.pdf_b64) {
              html += `<div class="rep-btns">`;
              if (data.csv_b64) {
                html += `<a download="recoshield_report.csv" href="${b64ToHref(data.csv_b64, 'text/csv')}">⬇️ Download CSV Report</a>`;
              }
              if (data.pdf_b64) {
                html += `<a download="recoshield_report.pdf" href="${b64ToHref(data.pdf_b64, 'application/pdf')}">⬇️ Download PDF Report</a>`;
              }
              html += `</div>`;
            }

            if (recs.length > 0) {
              html += `
                <table>
                  <thead>
                    <tr>
                      <th>File Name</th>
                      <th>Type</th>
                      <th>Size (Bytes)</th>
                      <th>Method</th>
                      <th>SHA-256 Hash</th>
                      <th>Verification</th>
                      <th>Action</th>
                    </tr>
                  </thead>
                  <tbody>
              `;
              recs.forEach(r => {
                const dlCell = r.file_b64
                  ? `<a class="dl-link" download="${r['File Name']}" href="${b64ToHref(r.file_b64, 'application/octet-stream')}">⬇️ Download</a>`
                  : `<span style="color:#94a3b8;">Saved in local folder</span>`;
                html += `
                  <tr>
                    <td>${r["File Name"]}</td>
                    <td>${r["File Type"]}</td>
                    <td>${r["Size (Bytes)"]}</td>
                    <td>${r["Recovery Method"]}</td>
                    <td style="font-family:monospace; font-size:11px;">${r["SHA-256 Hash"].slice(0, 20)}...</td>
                    <td>${r["Hash Verification"]}</td>
                    <td>${dlCell}</td>
                  </tr>
                `;
              });
              html += `</tbody></table>`;
            } else {
              html += `<p style="color:#cbd5e1;">Selected file types ke liye koi recoverable deleted file nahi mili.</p>`;
            }

            html += `</div>`;
            resArea.innerHTML = html;
          } catch (err) {
            msg.style.color = "#fca5a5";
            msg.textContent = "Agent se connection toot gaya. Confirm karein ki local_agent.py chal raha hai.";
          } finally {
            btn.disabled = false;
            btn.textContent = "🚀 Start Pen Drive Scan";
          }
        }

        loadDrives();
      </script>
    </body>
    </html>
    """.replace("__CONFIG_JSON__", config_json)

    components.html(bridge_html, height=680, scrolling=True)

# MODE 2: Disk Image Upload / Local File (Works on Cloud & Localhost without Agent)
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
            if f.lower().endswith((".img", ".dd", ".raw", ".001", ".bin", ".vhd"))
        ]
        if local_imgs:
            selected_local = st.sidebar.selectbox("Choose Local Image:", local_imgs)
            source_path = os.path.abspath(selected_local)
            source_label = selected_local
        else:
            st.sidebar.warning("Project folder mein koi local .img/.dd/.raw/.vhd file nahi mili.")

    start_btn = st.button("🚀 Start Image Recovery", type="primary", use_container_width=True)

    if start_btn:
        if not source_path:
            st.error("Pehle koi disk image (.img/.dd/.raw/.vhd/.zip) upload ya select karo.")
        elif not selected_types:
            st.error("Kam se kam ek file type select karo.")
        else:
            controller = RecoveryController()
            with st.spinner(f"Analyzing {source_label}... Please wait."):
                try:
                    results = controller.execute_recovery(
                        image_path=source_path,
                        method=recovery_method,
                        reference_hashes=reference_hashes,
                        allowed_types=selected_types,
                        max_scan_mb=int(max_scan_mb),
                        source_label=source_label,
                    )
                    st.session_state["img_results"] = results
                    st.session_state["img_label"] = source_label
                except Exception as e:
                    st.error(f"Recovery failed: {e}")

    if "img_results" in st.session_state:
        res = st.session_state["img_results"]
        records = res["records"]
        st.markdown("---")
        st.subheader(f"📊 Recovery Results — `{st.session_state.get('img_label', '')}`")

        for err in res["errors"]:
            st.warning(err)

        matched_count = sum(1 for r in records if r.get("Hash Verification") == "Match")
        col1, col2, col3 = st.columns(3)
        col1.metric("Detected Filesystem", res["filesystem"])
        col2.metric("Total Files Recovered", len(records))
        col3.metric("SHA-256 Verified Matches", matched_count)

        if records:
            df = pd.DataFrame(records)
            st.dataframe(
                df[["File Name", "File Type", "Size (Bytes)", "Recovery Method", "SHA-256 Hash", "Hash Verification"]],
                use_container_width=True,
            )

            st.subheader("📄 Download Forensic Reports")
            rcol1, rcol2 = st.columns(2)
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

            with st.expander("📁 Download Individual Recovered Files"):
                for idx, rec in enumerate(records):
                    fpath = rec["File Path"]
                    if os.path.exists(fpath):
                        with open(fpath, "rb") as f:
                            st.download_button(
                                label=f"⬇️ {rec['File Name']} ({rec['Size (Bytes)']} bytes) — {rec['Recovery Method']}",
                                data=f,
                                file_name=rec["File Name"],
                                key=f"dl_{idx}",
                            )