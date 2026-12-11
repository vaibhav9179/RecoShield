import os
import pandas as pd
import streamlit as st
from modules.recovery_controller import RecoveryController
from modules.drive_utils import is_admin, get_available_drives

st.set_page_config(
    page_title="RecoShield | Direct Drive & Forensic Recovery",
    page_icon="🛡️",
    layout="wide",
)

st.title("🛡️ RecoShield — Direct Drive & Forensic File Recovery")
st.caption("Direct Read-Only Pen Drive Scan • Filesystem Recovery (pytsk3) • Python Signature Carving • SHA-256 Verification")

# Sidebar Configuration
st.sidebar.header("⚙️ Recovery Configuration")

input_mode = st.sidebar.radio(
    "Select Recovery Source:",
    [
        "🔌 Direct Drive / Pen Drive (No .img needed)",
        "💿 Upload Forensic Image (.img/.dd/.raw)",
        "📁 Use Local .img File",
    ],
)

source_path = None
source_label = None

if input_mode == "🔌 Direct Drive / Pen Drive (No .img needed)":
    if not is_admin():
        st.sidebar.error("⚠️ Direct drive scan ke liye PowerShell ko 'Run as Administrator' se open karke Streamlit chalayein.")

    drives = get_available_drives()
    if drives:
        drive_map = {d["label"]: d for d in drives}
        selected_label = st.sidebar.selectbox("Choose Connected Drive:", list(drive_map.keys()))
        chosen = drive_map[selected_label]
        source_path = chosen["raw_path"]
        source_label = f"Drive {chosen['letter']} ({chosen['fstype']})"

        if not chosen["is_removable"]:
            st.sidebar.warning("Yeh Local Disk hai. Testing ke liye Pen Drive (USB) select karna best rahega.")
    else:
        st.sidebar.warning("Koi connected drive detect nahi hui.")

elif input_mode == "💿 Upload Forensic Image (.img/.dd/.raw)":
    uploaded_file = st.sidebar.file_uploader("Upload Disk Image", type=["img", "dd", "raw"])
    if uploaded_file is not None:
        os.makedirs("uploads", exist_ok=True)
        source_path = os.path.join("uploads", uploaded_file.name)
        source_label = uploaded_file.name
        with open(source_path, "wb") as f:
            f.write(uploaded_file.getbuffer())
        st.sidebar.success(f"Loaded: {uploaded_file.name}")

else:
    local_imgs = [f for f in os.listdir(".") if f.lower().endswith((".img", ".dd", ".raw"))]
    if local_imgs:
        selected_local = st.sidebar.selectbox("Choose Local Image:", local_imgs)
        source_path = os.path.abspath(selected_local)
        source_label = selected_local
    else:
        st.sidebar.warning("Project folder mein koi .img/.dd/.raw file nahi mili.")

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

max_scan_mb = 0
if recovery_method in ("Python Signature Carving", "Both"):
    max_scan_mb = st.sidebar.number_input(
        "Carving Scan Limit (MB) — 0 = Full Drive:",
        min_value=0,
        max_value=65536,
        value=500,
        step=100,
        help="Badi pen drive (32 GB) par fast demo ke liye 500 MB rakhein; poori drive scan karne ke liye 0 karein.",
    )

st.sidebar.markdown("---")
st.sidebar.subheader("🔐 Integrity Verification (Optional)")
ref_hash_text = st.sidebar.text_area(
    "Paste Reference SHA-256 Hashes (one per line):",
    height=100,
    placeholder="e.g.\n3a7bd3e2360a3d29eea436fcfb7e44c7...",
)

reference_hashes = []
for line in ref_hash_text.splitlines():
    parts = line.strip().split()
    if parts:
        reference_hashes.append(parts[0])

# Main Execution Button
start_btn = st.button("🚀 Start Recovery", type="primary", use_container_width=True)

if start_btn:
    if not source_path:
        st.error("Pehle koi valid drive ya disk image select karo.")
    elif not selected_types:
        st.error("Kam se kam ek file type (JPG, PNG, PDF, ya TXT) select karo.")
    elif source_path.startswith("\\\\.\\") and not is_admin():
        st.error("Access Denied! Direct pen drive scan ke liye PowerShell ko Administrator mode mein khol kar app run karo.")
    else:
        controller = RecoveryController()
        with st.spinner(f"Scanning {source_label} in read-only mode... Please wait."):
            try:
                results = controller.execute_recovery(
                    image_path=source_path,
                    method=recovery_method,
                    reference_hashes=reference_hashes,
                    allowed_types=selected_types,
                    max_scan_mb=int(max_scan_mb),
                    source_label=source_label,
                )
                st.session_state["recovery_results"] = results
                st.session_state["last_source"] = source_label
            except Exception as e:
                st.error(f"Recovery failed: {e}")

# Display Results
if "recovery_results" in st.session_state:
    res = st.session_state["recovery_results"]
    records = res["records"]

    st.markdown("---")
    st.subheader(f"📊 Recovery Results — `{st.session_state.get('last_source', '')}`")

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
        st.info("Selected file types ke liye koi recoverable deleted file nahi mili.")