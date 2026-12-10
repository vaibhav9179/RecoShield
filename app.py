import os
import subprocess
import pandas as pd
import streamlit as st
from modules.recovery_controller import RecoveryController

st.set_page_config(
    page_title="RecoShield | Digital Forensic Recovery",
    page_icon="🛡️",
    layout="wide",
)

st.title("🛡️ RecoShield — Digital Forensic File Recovery")
st.caption("Read-Only Forensic Disk Image Analysis • Filesystem Recovery (pytsk3) • File Carving (Scalpel) • SHA-256 Verification")

# Sidebar Configuration
st.sidebar.header("⚙️ Recovery Configuration")

input_mode = st.sidebar.radio(
    "Select Disk Image Source:",
    ["Upload Forensic Image (.img/.dd/.raw)", "Use Local Test Image (Fast Demo)"],
)

st.sidebar.markdown("---")
with st.sidebar.expander("🔌 Create .img from Pen Drive (Localhost)"):
    drive_letter = st.text_input("Pen Drive Letter (jaise E ya F):", value="E").strip().upper().replace(":", "")
    img_name = st.text_input("Output File Name:", value="pendrive.img").strip()
    if img_name and not img_name.endswith(".img"):
        img_name += ".img"

    if st.button("📸 Create .img Now", use_container_width=True):
        if not drive_letter or len(drive_letter) != 1 or not drive_letter.isalpha():
            st.error("Sahi drive letter daalo (sirf ek letter, jaise E ya F).")
        elif not img_name:
            st.error("Output file ka naam daalo.")
        else:
            ps_script = f'''
$drive = "\\\\.\\{drive_letter}:"
$outFile = "C:\\Users\\Public\\{img_name}"

Add-Type @"
using System;
using System.IO;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
public class RawDisk {{
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Auto)]
    static extern SafeFileHandle CreateFile(
        string lpFileName, uint dwDesiredAccess, uint dwShareMode,
        IntPtr lpSecurityAttributes, uint dwCreationDisposition,
        uint dwFlagsAndAttributes, IntPtr hTemplateFile);

    public static FileStream Open(string path) {{
        var h = CreateFile(path, 0x80000000, 3, IntPtr.Zero, 3, 0, IntPtr.Zero);
        if (h.IsInvalid) throw new IOException("Drive open nahi hui. Drive letter check karein.");
        return new FileStream(h, FileAccess.Read);
    }}
}}
"@

$in = [RawDisk]::Open($drive)
$out = [System.IO.File]::Create($outFile)
$buf = New-Object byte[] (4MB)
$copied = 0
try {{
    while (($n = $in.Read($buf, 0, $buf.Length)) -gt 0) {{
        $out.Write($buf, 0, $n)
        $copied += $n
        Write-Host ("`rCopied: {{0:N0}} MB" -f ($copied / 1MB)) -NoNewline
    }}
}} finally {{
    $in.Close()
    $out.Close()
}}
Write-Host "`nDone! File saved at: $outFile"
Pause
'''
            try:
                ps_path_wsl = "/mnt/c/Users/Public/recoshield_imager.ps1"
                with open(ps_path_wsl, "w") as f:
                    f.write(ps_script)

                subprocess.Popen([
                    "powershell.exe",
                    "-Command",
                    "Start-Process powershell -Verb RunAs -ArgumentList '-ExecutionPolicy Bypass -File C:\\Users\\Public\\recoshield_imager.ps1'"
                ])
                st.info("Windows par Admin popup aaya hoga—'Yes' par click karo. Complete hone ke baad page refresh karke 'Use Local Test Image' mein file select kar lena.")
            except Exception as e:
                st.error(f"Imager launch nahi ho paya: {e}")

image_path = None

if input_mode == "Upload Forensic Image (.img/.dd/.raw)":
    uploaded_file = st.sidebar.file_uploader(
        "Upload Disk Image", type=["img", "dd", "raw"]
    )
    if uploaded_file is not None:
        os.makedirs("uploads", exist_ok=True)
        image_path = os.path.join("uploads", uploaded_file.name)
        with open(image_path, "wb") as f:
            f.write(uploaded_file.getbuffer())
        st.sidebar.success(f"Loaded: {uploaded_file.name}")
else:
    local_imgs = {}
    for folder in [".", "/mnt/c/Users/Public"]:
        if os.path.exists(folder):
            for f in os.listdir(folder):
                if f.lower().endswith((".img", ".dd", ".raw")):
                    local_imgs[f] = os.path.abspath(os.path.join(folder, f))

    if local_imgs:
        selected_local = st.sidebar.selectbox("Choose Local Image:", list(local_imgs.keys()))
        image_path = local_imgs[selected_local]
    else:
        st.sidebar.warning("No local .img/.dd/.raw files found.")

recovery_method = st.sidebar.selectbox(
    "Recovery Method:",
    [
        "Both",
        "Filesystem Analysis (pytsk3)",
        "File Carving (Scalpel)",
    ],
)

st.sidebar.markdown("---")
st.sidebar.subheader("🔐 Integrity Verification (Optional)")
ref_hash_text = st.sidebar.text_area(
    "Paste Reference SHA-256 Hashes (one per line):",
    height=120,
    placeholder="e.g.\n3a7bd3e2360a3d29eea436fcfb7e44c7...",
)

# Parse reference hashes (handles raw hashes or sha256sum output format)
reference_hashes = []
for line in ref_hash_text.splitlines():
    parts = line.strip().split()
    if parts:
        reference_hashes.append(parts[0])

# Main Execution Button
start_btn = st.button("🚀 Start Forensic Recovery", type="primary", use_container_width=True)

if start_btn:
    if not image_path:
        st.error("Please upload or select a valid forensic disk image first.")
    else:
        controller = RecoveryController()
        with st.spinner("Analyzing disk image in read-only mode... Please wait."):
            try:
                results = controller.execute_recovery(
                    image_path=image_path,
                    method=recovery_method,
                    reference_hashes=reference_hashes,
                )
                st.session_state["recovery_results"] = results
                st.session_state["last_image"] = os.path.basename(image_path)
            except Exception as e:
                st.error(f"Recovery failed: {e}")

# Display Results
if "recovery_results" in st.session_state:
    res = st.session_state["recovery_results"]
    records = res["records"]

    st.markdown("---")
    st.subheader(f"📊 Recovery Results — `{st.session_state.get('last_image', '')}`")

    if res["errors"]:
        for err in res["errors"]:
            st.warning(err)

    matched_count = sum(1 for r in records if r.get("Hash Verification") == "Match")

    col1, col2, col3 = st.columns(3)
    col1.metric("Detected Filesystem", res["filesystem"])
    col2.metric("Total Files Recovered", len(records))
    col3.metric("SHA-256 Verified Matches", matched_count)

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
        st.dataframe(df[display_cols], use_container_width=True)

        # Report Download Section
        st.subheader("📄 Download Forensic Reports")
        rcol1, rcol2 = st.columns(2)

        if res["csv_report"] and os.path.exists(res["csv_report"]):
            with open(res["csv_report"], "rb") as f:
                rcol1.download_button(
                    label="⬇️ Download CSV Report",
                    data=f,
                    file_name=os.path.basename(res["csv_report"]),
                    mime="text/csv",
                    use_container_width=True,
                )

        if res["pdf_report"] and os.path.exists(res["pdf_report"]):
            with open(res["pdf_report"], "rb") as f:
                rcol2.download_button(
                    label="⬇️ Download PDF Report",
                    data=f,
                    file_name=os.path.basename(res["pdf_report"]),
                    mime="application/pdf",
                    use_container_width=True,
                )

        # Individual File Download Section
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
    else:
        st.info("No recoverable deleted files were found with the selected method.")