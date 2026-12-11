import base64
import csv
import ctypes
import hashlib
import io
import json
import os
import traceback
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import psutil
import pytsk3

try:
    from PIL import Image
    HAS_PIL = True
except ImportError:
    HAS_PIL = False

try:
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4, landscape
    from reportlab.lib.styles import getSampleStyleSheet
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
    HAS_REPORTLAB = True
except ImportError:
    HAS_REPORTLAB = False

HOST = "127.0.0.1"
PORT = 8765

SIGNATURES = {
    "JPG": {
        "header": b"\xff\xd8\xff",
        "footer": b"\xff\xd9",
        "max_size": 15 * 1024 * 1024,
        "ext": ".jpg",
    },
    "PNG": {
        "header": b"\x89PNG\r\n\x1a\n",
        "footer": b"IEND\xaeB`\x82",
        "max_size": 15 * 1024 * 1024,
        "ext": ".png",
    },
    "PDF": {
        "header": b"%PDF-",
        "footer": b"%%EOF",
        "max_size": 30 * 1024 * 1024,
        "ext": ".pdf",
    },
}


def is_admin():
    if os.name != "nt":
        return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def get_pen_drives():
    """Return ONLY removable USB Pen Drives (internal hard drives excluded)."""
    if os.name != "nt":
        return []

    drives = []
    for part in psutil.disk_partitions(all=False):
        drive_letter = part.device.rstrip("\\")
        if drive_letter.upper() == "C:":
            continue
        # Sirf removable Pen Drives allow karo, internal hard drives skip karo
        if "removable" not in part.opts.lower():
            continue

        try:
            usage = psutil.disk_usage(part.mountpoint)
            size_str = f"{usage.total / (1024 ** 3):.2f} GB"
        except Exception:
            size_str = "Unknown Size"

        drives.append({
            "letter": drive_letter,
            "raw_path": f"\\\\.\\{drive_letter}",
            "fstype": part.fstype or "Unknown",
            "label": f"{drive_letter} — Pen Drive ({part.fstype or 'RAW'}, {size_str})",
        })

    drives.sort(key=lambda d: d["letter"])
    return drives


def calc_sha256(file_path):
    sha = hashlib.sha256()
    with open(file_path, "rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            sha.update(chunk)
    return sha.hexdigest()


def verify_hash(file_hash, ref_hashes):
    if not ref_hashes:
        return "Not Provided"
    clean = {h.strip().lower() for h in ref_hashes if h.strip()}
    if not clean:
        return "Not Provided"
    return "Match" if file_hash.lower() in clean else "Mismatch"


def detect_fs(fs_info):
    ftype = fs_info.info.ftype
    if ftype in (
        pytsk3.TSK_FS_TYPE_FAT12,
        pytsk3.TSK_FS_TYPE_FAT16,
        pytsk3.TSK_FS_TYPE_FAT32,
        pytsk3.TSK_FS_TYPE_FAT_DETECT,
    ):
        return "FAT32 / FAT"
    if ftype in (pytsk3.TSK_FS_TYPE_NTFS, pytsk3.TSK_FS_TYPE_NTFS_DETECT):
        return "NTFS"
    return str(ftype)


def extract_dir(fs_info, dir_path, out_dir, allowed_set, seen_inodes, records):
    try:
        directory = fs_info.open_dir(path=dir_path)
    except Exception:
        return

    for entry in directory:
        if not entry.info.name or not entry.info.meta:
            continue
        name = entry.info.name.name.decode("utf-8", errors="ignore")
        if name in (".", "..") or name.startswith("$"):
            continue

        inode = entry.info.meta.addr
        if inode in seen_inodes:
            continue

        name_unalloc = bool(entry.info.name.flags & pytsk3.TSK_FS_NAME_FLAG_UNALLOC)
        meta_unalloc = bool(entry.info.meta.flags & pytsk3.TSK_FS_META_FLAG_UNALLOC)
        is_reg = entry.info.meta.type == pytsk3.TSK_FS_META_TYPE_REG
        is_deleted = name_unalloc or meta_unalloc or (dir_path == "/$OrphanFiles")

        if is_deleted and is_reg and entry.info.meta.size > 0:
            clean_name = "".join(c if c.isalnum() or c in "._-" else "_" for c in name)
            base, ext = os.path.splitext(clean_name)
            fext = ext.lstrip(".").upper() if ext else "UNKNOWN"
            if fext == "JPEG":
                fext = "JPG"

            if allowed_set and fext not in allowed_set:
                continue

            out_path = os.path.join(out_dir, clean_name)
            idx = 1
            while os.path.exists(out_path):
                out_path = os.path.join(out_dir, f"{base}_{idx}{ext}")
                idx += 1

            size = entry.info.meta.size
            offset = 0
            try:
                with open(out_path, "wb") as out_f:
                    while offset < size:
                        data = entry.read_random(offset, min(1024 * 1024, size - offset))
                        if not data:
                            break
                        out_f.write(data)
                        offset += len(data)
            except Exception:
                continue

            seen_inodes.add(inode)
            actual_size = os.path.getsize(out_path)
            records.append({
                "File Name": os.path.basename(out_path),
                "File Type": fext,
                "Size (Bytes)": actual_size,
                "Recovery Method": "Filesystem Analysis (pytsk3)",
                "SHA-256 Hash": calc_sha256(out_path),
                "File Path": out_path,
            })


def run_pytsk3(raw_path, out_dir, allowed_types):
    os.makedirs(out_dir, exist_ok=True)
    allowed_set = {t.upper() for t in allowed_types} if allowed_types else None
    records = []
    seen = set()

    img = pytsk3.Img_Info(raw_path)
    fs = pytsk3.FS_Info(img)
    fs_type = detect_fs(fs)
    extract_dir(fs, "/", out_dir, allowed_set, seen, records)
    extract_dir(fs, "/$OrphanFiles", out_dir, allowed_set, seen, records)
    return fs_type, records


def is_valid_carved(ftype, raw_bytes):
    if ftype in ("JPG", "PNG"):
        if not HAS_PIL:
            return True
        try:
            with Image.open(io.BytesIO(raw_bytes)) as im:
                im.load()
            return True
        except Exception:
            return False
    if ftype == "PDF":
        return (b"xref" in raw_bytes or b"startxref" in raw_bytes) and b"/Page" in raw_bytes
    return True


def run_carver(raw_path, out_dir, allowed_types, max_scan_mb=500):
    os.makedirs(out_dir, exist_ok=True)
    selected = [t.upper() for t in (allowed_types or ["JPG", "PNG", "PDF"]) if t.upper() in SIGNATURES]
    if not selected:
        return []

    chunk_size = 4 * 1024 * 1024
    max_bytes = max_scan_mb * 1024 * 1024 if max_scan_mb > 0 else 0
    overlap = 64

    records = []
    counter = 0
    scanned = 0
    buf = b""

    with open(raw_path, "rb") as src:
        while True:
            chunk = src.read(chunk_size)
            eof = not chunk
            if not eof:
                scanned += len(chunk)

            limit_hit = bool(max_bytes and scanned >= max_bytes)
            final_pass = eof or limit_hit

            data = buf + chunk
            if not data:
                break

            earliest_pending = len(data)

            for ftype in selected:
                sig = SIGNATURES[ftype]
                hdr = sig["header"]
                ftr = sig["footer"]
                msize = sig["max_size"]

                pos = 0
                while True:
                    start = data.find(hdr, pos)
                    if start == -1:
                        break

                    next_hdr = data.find(hdr, start + len(hdr))
                    limit = start + msize
                    if next_hdr != -1 and next_hdr < limit:
                        limit = next_hdr

                    if next_hdr == -1 and len(data) < limit and not final_pass:
                        if start < earliest_pending:
                            earliest_pending = start
                        break

                    end = data.rfind(ftr, start + len(hdr), min(len(data), limit))
                    if end != -1:
                        end_pos = end + len(ftr)
                        carved = data[start:end_pos]
                        if 512 <= len(carved) <= msize and is_valid_carved(ftype, carved):
                            counter += 1
                            fname = f"carved_{counter:04d}{sig['ext']}"
                            out_path = os.path.join(out_dir, fname)
                            with open(out_path, "wb") as out_f:
                                out_f.write(carved)
                            records.append({
                                "File Name": fname,
                                "File Type": ftype,
                                "Size (Bytes)": len(carved),
                                "Recovery Method": "Python Signature Carving",
                                "SHA-256 Hash": calc_sha256(out_path),
                                "File Path": out_path,
                            })
                        pos = end_pos
                    else:
                        pos = start + len(hdr)

            if final_pass:
                break

            if earliest_pending < len(data):
                buf = data[earliest_pending:]
            else:
                buf = data[-overlap:] if len(data) >= overlap else data

    return records


def build_csv_b64(records):
    buf = io.StringIO()
    cols = ["File Name", "File Type", "Size (Bytes)", "Recovery Method", "SHA-256 Hash", "Hash Verification"]
    writer = csv.DictWriter(buf, fieldnames=cols, extrasaction="ignore")
    writer.writeheader()
    for r in records:
        writer.writerow(r)
    return base64.b64encode(buf.getvalue().encode("utf-8")).decode("ascii")


def build_pdf_b64(records, source_label, fs_type, method):
    if not HAS_REPORTLAB:
        return None
    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=landscape(A4))
    styles = getSampleStyleSheet()
    elements = [
        Paragraph("RecoShield — Pen Drive Recovery Report", styles["Title"]),
        Paragraph(
            f"Source: {source_label} | Filesystem: {fs_type} | Method: {method} | "
            f"Time: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
            styles["Normal"],
        ),
        Spacer(1, 12),
    ]
    table_data = [["File Name", "Type", "Size (B)", "Method", "SHA-256 Hash", "Verification"]]
    for r in records:
        table_data.append([
            r["File Name"][:28],
            r["File Type"],
            str(r["Size (Bytes)"]),
            r["Recovery Method"],
            r["SHA-256 Hash"][:24] + "...",
            r["Hash Verification"],
        ])
    tbl = Table(table_data, repeatRows=1)
    tbl.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1f2937")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
        ("FONTSIZE", (0, 0), (-1, -1), 8),
    ]))
    elements.append(tbl)
    doc.build(elements)
    return base64.b64encode(buf.getvalue()).decode("ascii")


class AgentHandler(BaseHTTPRequestHandler):
    def _set_headers(self, status=200):
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.send_header("Access-Control-Allow-Private-Network", "true")
        self.end_headers()

    def do_OPTIONS(self):
        self._set_headers(204)

    def do_GET(self):
        if self.path == "/status":
            self._set_headers(200)
            self.wfile.write(json.dumps({
                "ok": True,
                "is_admin": is_admin(),
            }).encode("utf-8"))
        elif self.path == "/drives":
            self._set_headers(200)
            self.wfile.write(json.dumps({
                "ok": True,
                "is_admin": is_admin(),
                "drives": get_pen_drives(),
            }).encode("utf-8"))
        else:
            self._set_headers(404)
            self.wfile.write(json.dumps({"ok": False, "error": "Not found"}).encode("utf-8"))

    def do_POST(self):
        if self.path != "/scan":
            self._set_headers(404)
            self.wfile.write(json.dumps({"ok": False, "error": "Not found"}).encode("utf-8"))
            return

        if not is_admin():
            self._set_headers(403)
            self.wfile.write(json.dumps({
                "ok": False,
                "error": "Agent Administrator mode mein nahi chal raha. PowerShell ko 'Run as Administrator' se open karke local_agent.py chalayein."
            }).encode("utf-8"))
            return

        try:
            length = int(self.headers.get("Content-Length", 0))
            payload = json.loads(self.rfile.read(length).decode("utf-8"))

            raw_path = payload.get("raw_path", "")
            method = payload.get("method", "Both")
            allowed_types = payload.get("allowed_types", ["JPG", "PNG", "PDF"])
            max_scan_mb = int(payload.get("max_scan_mb", 500))
            ref_hashes = payload.get("reference_hashes", [])

            valid_drives = {d["raw_path"]: d for d in get_pen_drives()}
            if raw_path not in valid_drives:
                self._set_headers(400)
                self.wfile.write(json.dumps({
                    "ok": False,
                    "error": "Selected Pen Drive connected nahi hai ya valid removable drive nahi hai."
                }).encode("utf-8"))
                return

            drive_info = valid_drives[raw_path]
            ts = datetime.now().strftime("%Y%m%d_%H%M%S")
            session_dir = os.path.abspath(os.path.join("RecoShield_Recovered", f"session_{ts}"))
            os.makedirs(session_dir, exist_ok=True)

            fs_type = "Not Analyzed"
            records = []
            errors = []

            if method in ("Filesystem Analysis (pytsk3)", "Both"):
                try:
                    fs_type, fs_recs = run_pytsk3(
                        raw_path, os.path.join(session_dir, "filesystem"), allowed_types
                    )
                    records.extend(fs_recs)
                except Exception as e:
                    fs_type = "Unavailable / Damaged"
                    errors.append(f"Filesystem analysis skipped: {e}")

            if method in ("Python Signature Carving", "Both"):
                try:
                    carved_recs = run_carver(
                        raw_path, os.path.join(session_dir, "carved"), allowed_types, max_scan_mb
                    )
                    records.extend(carved_recs)
                except Exception as e:
                    errors.append(f"Carving failed: {e}")

            ui_records = []
            for r in records:
                r["Hash Verification"] = verify_hash(r["SHA-256 Hash"], ref_hashes)
                file_b64 = None
                if r["Size (Bytes)"] <= 10 * 1024 * 1024 and os.path.exists(r["File Path"]):
                    with open(r["File Path"], "rb") as rf:
                        file_b64 = base64.b64encode(rf.read()).decode("ascii")

                ui_records.append({
                    "File Name": r["File Name"],
                    "File Type": r["File Type"],
                    "Size (Bytes)": r["Size (Bytes)"],
                    "Recovery Method": r["Recovery Method"],
                    "SHA-256 Hash": r["SHA-256 Hash"],
                    "Hash Verification": r["Hash Verification"],
                    "file_b64": file_b64,
                })

            csv_b64 = build_csv_b64(records) if records else None
            pdf_b64 = build_pdf_b64(records, drive_info["label"], fs_type, method) if records else None

            self._set_headers(200)
            self.wfile.write(json.dumps({
                "ok": True,
                "filesystem": fs_type,
                "source_label": drive_info["label"],
                "output_folder": session_dir,
                "records": ui_records,
                "csv_b64": csv_b64,
                "pdf_b64": pdf_b64,
                "errors": errors,
            }).encode("utf-8"))

        except Exception as e:
            traceback.print_exc()
            self._set_headers(500)
            self.wfile.write(json.dumps({"ok": False, "error": str(e)}).encode("utf-8"))

    def log_message(self, format, *args):
        print(f"[Agent] {args[0]}")


if __name__ == "__main__":
    print("=" * 60)
    print("🛡️  RecoShield Local Pen Drive Agent")
    print(f"🌐 Listening on: http://{HOST}:{PORT}")
    print(f"🔐 Admin Mode  : {'YES (Ready)' if is_admin() else 'NO (Please run PowerShell as Administrator!)'}")
    print("=" * 60)
    server = ThreadingHTTPServer((HOST, PORT), AgentHandler)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nAgent stopped.")