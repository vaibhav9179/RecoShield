import base64
import csv
import ctypes
import hashlib
import io
import json
import os
import threading
import time
import traceback
import uuid
import zipfile
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

import psutil

try:
    import pytsk3
except ImportError:
    pytsk3 = None

try:
    from PIL import Image
    HAS_PIL = True
except ImportError:
    Image = None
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

JOBS = {}
JOBS_LOCK = threading.Lock()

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


def update_job(
    job_id,
    stage=None,
    percent=None,
    detail=None,
    found_file=None,
    status=None,
    result=None,
    error=None,
):
    with JOBS_LOCK:
        job = JOBS.get(job_id)
        if not job:
            return
        if stage is not None:
            job["stage"] = stage
        if percent is not None:
            job["percent"] = max(0, min(100, int(percent)))
        if detail is not None:
            job["detail"] = detail
        if found_file:
            job["found_count"] += 1
            job["logs"].append(found_file)
            if len(job["logs"]) > 150:
                job["logs"] = job["logs"][-150:]
        if status is not None:
            job["status"] = status
        if result is not None:
            job["result"] = result
        if error is not None:
            job["error"] = error


def is_admin():
    if os.name != "nt":
        return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def get_drives(include_fixed=False):
    """Return removable USB Pen Drives by default, and optionally non-C: Hard Drives."""
    if os.name != "nt":
        return []

    drives = []
    for part in psutil.disk_partitions(all=False):
        drive_letter = part.device.rstrip("\\")
        if drive_letter.upper() == "C:":
            continue

        is_removable = "removable" in part.opts.lower()
        if not is_removable and not include_fixed:
            continue

        total_bytes = 0
        try:
            usage = psutil.disk_usage(part.mountpoint)
            total_bytes = usage.total
            size_str = f"{total_bytes / (1024 ** 3):.2f} GB"
        except Exception:
            size_str = "Unknown Size"

        tag = "🔌 Pen Drive" if is_removable else "💽 Hard Drive / Partition"
        drives.append({
            "letter": drive_letter,
            "raw_path": f"\\\\.\\{drive_letter}",
            "fstype": part.fstype or "Unknown",
            "is_removable": is_removable,
            "total_bytes": total_bytes,
            "label": f"{drive_letter} — {tag} ({part.fstype or 'RAW'}, {size_str})",
        })

    drives.sort(key=lambda d: (not d["is_removable"], d["letter"]))
    return drives


def calc_sha256(file_path):
    sha = hashlib.sha256()
    with open(file_path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            sha.update(chunk)
    return sha.hexdigest()


def verify_hash(file_hash, ref_hashes):
    if not ref_hashes:
        return "Not Provided"
    clean = {h.strip().lower() for h in ref_hashes if h.strip()}
    if not clean:
        return "Not Provided"
    return "Match" if file_hash.lower() in clean else "Mismatch"


def build_image_preview(fpath):
    """Returns (thumb_b64, preview_b64, is_corrupt)."""
    if HAS_PIL:
        try:
            with Image.open(fpath) as im:
                im.load()
                thumb = im.copy()
                thumb.thumbnail((180, 180))
                t_buf = io.BytesIO()
                thumb.convert("RGB").save(t_buf, format="JPEG", quality=75)
                thumb_b64 = base64.b64encode(t_buf.getvalue()).decode("ascii")

                zoom = im.copy()
                zoom.thumbnail((1400, 1400))
                z_buf = io.BytesIO()
                zoom.convert("RGB").save(z_buf, format="JPEG", quality=85)
                preview_b64 = base64.b64encode(z_buf.getvalue()).decode("ascii")
                return thumb_b64, preview_b64, False
        except Exception:
            return None, None, True

    try:
        if os.path.getsize(fpath) <= 4 * 1024 * 1024:
            with open(fpath, "rb") as f:
                raw_b64 = base64.b64encode(f.read()).decode("ascii")
            return raw_b64, raw_b64, False
    except Exception:
        pass
    return None, None, True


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


def extract_dir(fs_info, dir_path, out_dir, allowed_set, seen_inodes, records, job_id, cancel_event):
    if cancel_event.is_set():
        return
    try:
        directory = fs_info.open_dir(path=dir_path)
    except Exception:
        return

    for entry in directory:
        if cancel_event.is_set():
            return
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
                        if cancel_event.is_set():
                            break
                        data = entry.read_random(offset, min(1024 * 1024, size - offset))
                        if not data:
                            break
                        out_f.write(data)
                        offset += len(data)
            except Exception:
                continue

            seen_inodes.add(inode)
            actual_size = os.path.getsize(out_path)
            saved_name = os.path.basename(out_path)
            records.append({
                "File Name": saved_name,
                "File Type": fext,
                "Size (Bytes)": actual_size,
                "Recovery Method": "Filesystem Analysis (pytsk3)",
                "SHA-256 Hash": calc_sha256(out_path),
                "File Path": out_path,
            })
            update_job(
                job_id,
                found_file=f"[✓] pytsk3: {saved_name} ({round(actual_size / 1024, 1)} KB)",
            )


def run_pytsk3(raw_path, out_dir, allowed_types, job_id, cancel_event, p_range=(5, 25)):
    if pytsk3 is None:
        raise RuntimeError("pytsk3 library installed nahi hai.")

    os.makedirs(out_dir, exist_ok=True)
    allowed_set = {t.upper() for t in allowed_types} if allowed_types else None
    records = []
    seen = set()
    p_start, p_end = p_range
    mid_pct = (p_start + p_end) // 2

    img = pytsk3.Img_Info(raw_path)
    fs = pytsk3.FS_Info(img)
    fs_type = detect_fs(fs)

    update_job(
        job_id,
        stage=f"2/5 • Scanning Deleted Metadata ({fs_type} • pytsk3)...",
        percent=p_start + 2,
        detail="Scanning root directory...",
    )
    extract_dir(fs, "/", out_dir, allowed_set, seen, records, job_id, cancel_event)

    if not cancel_event.is_set():
        update_job(job_id, percent=mid_pct, detail="Scanning /$OrphanFiles...")
        extract_dir(fs, "/$OrphanFiles", out_dir, allowed_set, seen, records, job_id, cancel_event)

    update_job(job_id, percent=p_end)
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


def run_carver(
    raw_path,
    out_dir,
    allowed_types,
    max_scan_mb,
    drive_total_bytes,
    job_id,
    cancel_event,
    p_range=(25, 85),
):
    os.makedirs(out_dir, exist_ok=True)
    selected = [t.upper() for t in (allowed_types or ["JPG", "PNG", "PDF"]) if t.upper() in SIGNATURES]
    if not selected:
        return []

    chunk_size = 4 * 1024 * 1024
    max_bytes = int(max_scan_mb) * 1024 * 1024 if max_scan_mb and max_scan_mb > 0 else 0
    overlap = 64

    if drive_total_bytes and max_bytes:
        total_target = min(drive_total_bytes, max_bytes)
    else:
        total_target = max_bytes or drive_total_bytes or 0

    p_start, p_end = p_range
    p_span = max(1, p_end - p_start)

    records = []
    counter = 0
    scanned = 0
    buf = b""
    t0 = time.time()

    with open(raw_path, "rb") as src:
        while True:
            if cancel_event.is_set():
                update_job(job_id, stage="Scan stopped by user — finalizing recovered files...")
                break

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
                if cancel_event.is_set():
                    break
                sig = SIGNATURES[ftype]
                hdr = sig["header"]
                ftr = sig["footer"]
                msize = sig["max_size"]

                pos = 0
                while True:
                    start = data.find(hdr, pos)
                    if start == -1:
                        break

                    next_hdr = data.find(hdr, start + len(header if False else hdr))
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
                            update_job(
                                job_id,
                                found_file=f"[✓] Carved: {fname} ({round(len(carved) / 1024, 1)} KB)",
                            )
                        pos = end_pos
                    else:
                        pos = start + len(hdr)

            # Live 0-100% progress, MB/s speed aur ETA update
            elapsed = max(0.05, time.time() - t0)
            mb_done = scanned / (1024 * 1024)
            speed = mb_done / elapsed

            if total_target > 0:
                ratio = min(1.0, scanned / total_target)
                pct = int(p_start + ratio * p_span)
                total_mb = total_target / (1024 * 1024)
                eta = int(max(0.0, total_mb - mb_done) / speed) if speed > 0.1 else 0
                detail = f"{mb_done:.1f} MB / {total_mb:.0f} MB • {speed:.1f} MB/s • ETA ~{eta}s"
                stage_txt = f"3/5 • Carving Raw Sectors ({mb_done:.0f} / {total_mb:.0f} MB)..."
            else:
                pct = min(p_end - 1, p_start + int((mb_done / 500.0) * p_span))
                detail = f"{mb_done:.1f} MB scanned • {speed:.1f} MB/s"
                stage_txt = f"3/5 • Carving Raw Sectors ({mb_done:.0f} MB scanned)..."

            update_job(job_id, stage=stage_txt, percent=pct, detail=detail)

            if final_pass:
                break

            if earliest_pending < len(data):
                buf = data[earliest_pending:]
            else:
                buf = data[-overlap:] if len(data) >= overlap else data

    update_job(job_id, percent=p_end)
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
        Paragraph("RecoShield — Drive Recovery Report", styles["Title"]),
        Paragraph(
            f"Source: {source_label} | Filesystem: {fs_type} | Method: {method} | "
            f"Time: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
            styles["Normal"],
        ),
        Spacer(1, 12),
    ]
    table_data = [["File Name", "Type", "Size (B)", "Method", "SHA-256 Hash", "Verification"]]
    for r in records[:200]:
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


def run_scan_job(job_id, payload, drive_info):
    with JOBS_LOCK:
        cancel_event = JOBS[job_id]["cancel_event"]

    try:
        raw_path = payload.get("raw_path", "")
        method = payload.get("method", "Both")
        allowed_types = payload.get("allowed_types", ["JPG", "PNG", "PDF", "TXT"])
        max_scan_mb = int(payload.get("max_scan_mb", 500) or 0)
        ref_hashes = payload.get("reference_hashes", [])

        # Stage 1: Prepare Read-Only Stream (0 -> 5%)
        update_job(
            job_id,
            stage="1/5 • Preparing Read-Only Drive Stream...",
            percent=3,
            detail=f"Target: {drive_info['label']}",
        )

        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        session_dir = os.path.abspath(os.path.join("RecoShield_Recovered", f"session_{ts}"))
        os.makedirs(session_dir, exist_ok=True)
        update_job(job_id, percent=5)

        fs_type = "Not Analyzed"
        records = []
        errors = []

        run_tsk = method in ("Filesystem Analysis (pytsk3)", "Both")
        run_carve = method in ("Python Signature Carving", "Both")

        # Stage 2: pytsk3 Metadata Scan
        if run_tsk and not cancel_event.is_set():
            tsk_range = (5, 25) if run_carve else (10, 85)
            update_job(
                job_id,
                stage="2/5 • Scanning Deleted Metadata (pytsk3)...",
                percent=tsk_range[0],
            )
            try:
                fs_type, fs_recs = run_pytsk3(
                    raw_path,
                    os.path.join(session_dir, "filesystem"),
                    allowed_types,
                    job_id,
                    cancel_event,
                    p_range=tsk_range,
                )
                records.extend(fs_recs)
            except Exception as e:
                fs_type = "Unavailable / Damaged"
                errors.append(f"Filesystem analysis skipped: {e}")
                update_job(job_id, percent=tsk_range[1])

        # Stage 3: Raw Signature Carving
        if run_carve and not cancel_event.is_set():
            carve_range = (25, 85) if run_tsk else (10, 85)
            update_job(
                job_id,
                stage="3/5 • Starting Signature Carving...",
                percent=carve_range[0],
            )
            try:
                carved_recs = run_carver(
                    raw_path,
                    os.path.join(session_dir, "carved"),
                    allowed_types,
                    max_scan_mb=max_scan_mb,
                    drive_total_bytes=drive_info.get("total_bytes", 0),
                    job_id=job_id,
                    cancel_event=cancel_event,
                    p_range=carve_range,
                )
                records.extend(carved_recs)
            except Exception as e:
                errors.append(f"Carving failed: {e}")

        if cancel_event.is_set():
            errors.append("Scan user dwara beech mein roka gaya — ab tak mili files save kar li gayi hain.")

        # Stage 4: SHA-256 Verification & Previews (85 -> 95%)
        update_job(
            job_id,
            stage="4/5 • Verifying SHA-256 & Generating Previews...",
            percent=86,
            detail=f"Processing {len(records)} recovered file(s)...",
        )

        total_r = max(1, len(records))
        file_paths = []
        ui_records = []

        for idx, r in enumerate(records):
            fpath = r["File Path"]
            file_paths.append((r["File Name"], fpath))
            r["Hash Verification"] = verify_hash(r["SHA-256 Hash"], ref_hashes)

            ext = os.path.splitext(r["File Name"])[1].lower()
            thumb_b64 = None
            preview_b64 = None
            is_corrupt = False
            txt_snippet = None

            if ext in (".jpg", ".jpeg", ".png") and os.path.exists(fpath):
                thumb_b64, preview_b64, is_corrupt = build_image_preview(fpath)
            elif ext == ".txt" and os.path.exists(fpath):
                try:
                    with open(fpath, "r", encoding="utf-8", errors="ignore") as tf:
                        txt_snippet = tf.read(220).strip()
                except Exception:
                    txt_snippet = ""

            ui_records.append({
                "idx": idx,
                "File Name": r["File Name"],
                "File Type": r["File Type"],
                "Size (Bytes)": r["Size (Bytes)"],
                "Recovery Method": r["Recovery Method"],
                "SHA-256 Hash": r["SHA-256 Hash"],
                "Hash Verification": r["Hash Verification"],
                "thumb_b64": thumb_b64,
                "preview_b64": preview_b64,
                "is_corrupt": is_corrupt,
                "txt_snippet": txt_snippet,
            })

            pct = 86 + int(((idx + 1) / total_r) * 9)
            update_job(job_id, percent=pct, detail=f"Processed {idx + 1}/{len(records)} files")

        # Stage 5: CSV & PDF Reports (95 -> 100%)
        update_job(
            job_id,
            stage="5/5 • Generating CSV & PDF Reports...",
            percent=96,
            detail="Exporting forensic reports...",
        )
        csv_b64 = build_csv_b64(records) if records else None
        pdf_b64 = build_pdf_b64(records, drive_info["label"], fs_type, method) if records else None

        with JOBS_LOCK:
            JOBS[job_id]["file_paths"] = file_paths

        result_payload = {
            "ok": True,
            "job_id": job_id,
            "filesystem": fs_type,
            "source_label": drive_info["label"],
            "output_folder": session_dir,
            "records": ui_records,
            "csv_b64": csv_b64,
            "pdf_b64": pdf_b64,
            "errors": errors,
        }
        update_job(
            job_id,
            stage="Scan Complete!" if not cancel_event.is_set() else "Stopped (Partial Results Ready)",
            percent=100,
            detail=f"Done • {len(ui_records)} file(s) recovered",
            status="done",
            result=result_payload,
        )

    except Exception as e:
        traceback.print_exc()
        update_job(job_id, stage="Scan Failed", status="error", error=str(e))


class AgentHandler(BaseHTTPRequestHandler):
    def _set_headers(self, status=200, content_type="application/json", extra_headers=None):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.send_header("Access-Control-Allow-Private-Network", "true")
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()

    def do_OPTIONS(self):
        self._set_headers(204)

    def do_GET(self):
        parsed = urlparse(self.path)
        qs = parse_qs(parsed.query)

        if parsed.path == "/status":
            self._set_headers(200)
            self.wfile.write(json.dumps({
                "ok": True,
                "is_admin": is_admin(),
            }).encode("utf-8"))

        elif parsed.path == "/drives":
            include_fixed = qs.get("include_fixed", ["0"])[0] == "1"
            self._set_headers(200)
            self.wfile.write(json.dumps({
                "ok": True,
                "is_admin": is_admin(),
                "drives": get_drives(include_fixed=include_fixed),
            }).encode("utf-8"))

        elif parsed.path == "/progress":
            job_id = qs.get("job_id", [""])[0]
            with JOBS_LOCK:
                job = JOBS.get(job_id)
                if not job:
                    self._set_headers(404)
                    self.wfile.write(json.dumps({"ok": False, "error": "Invalid job_id"}).encode("utf-8"))
                    return
                resp = {
                    "ok": True,
                    "status": job["status"],
                    "stage": job["stage"],
                    "percent": job["percent"],
                    "detail": job["detail"],
                    "found_count": job["found_count"],
                    "logs": list(job["logs"]),
                    "error": job["error"],
                    "result": job["result"] if job["status"] == "done" else None,
                }
            self._set_headers(200)
            self.wfile.write(json.dumps(resp).encode("utf-8"))

        elif parsed.path == "/file":
            job_id = qs.get("job_id", [""])[0]
            idx = int(qs.get("idx", ["-1"])[0])
            with JOBS_LOCK:
                job = JOBS.get(job_id)
                files = job.get("file_paths", []) if job else []
            if not job or idx < 0 or idx >= len(files):
                self._set_headers(404)
                self.wfile.write(b'{"ok": false, "error": "File not found"}')
                return
            fname, fpath = files[idx]
            if not os.path.exists(fpath):
                self._set_headers(404)
                self.wfile.write(b'{"ok": false, "error": "File missing on disk"}')
                return
            with open(fpath, "rb") as f:
                data = f.read()
            self._set_headers(
                200,
                content_type="application/octet-stream",
                extra_headers={"Content-Disposition": f'attachment; filename="{fname}"'},
            )
            self.wfile.write(data)

        elif parsed.path == "/download_zip":
            job_id = qs.get("job_id", [""])[0]
            with JOBS_LOCK:
                job = JOBS.get(job_id)
                files = list(job.get("file_paths", [])) if job else []
            if not job or not files:
                self._set_headers(404)
                self.wfile.write(b'{"ok": false, "error": "No recovered files for this job"}')
                return

            zip_buf = io.BytesIO()
            with zipfile.ZipFile(zip_buf, "w", zipfile.ZIP_DEFLATED) as zf:
                used_names = set()
                for fname, fpath in files:
                    if not os.path.exists(fpath):
                        continue
                    arcname = fname
                    n = 1
                    while arcname in used_names:
                        base, ext = os.path.splitext(fname)
                        arcname = f"{base}_{n}{ext}"
                        n += 1
                    used_names.add(arcname)
                    zf.write(fpath, arcname=arcname)

            zip_bytes = zip_buf.getvalue()
            self._set_headers(
                200,
                content_type="application/zip",
                extra_headers={"Content-Disposition": f'attachment; filename="RecoShield_Recovered_{job_id}.zip"'},
            )
            self.wfile.write(zip_bytes)

        else:
            self._set_headers(404)
            self.wfile.write(json.dumps({"ok": False, "error": "Not found"}).encode("utf-8"))

    def do_POST(self):
        parsed = urlparse(self.path)
        length = int(self.headers.get("Content-Length", 0))
        raw = self.rfile.read(length) if length > 0 else b"{}"
        try:
            body = json.loads(raw.decode("utf-8"))
        except Exception:
            body = {}

        if parsed.path == "/scan":
            if not is_admin():
                self._set_headers(403)
                self.wfile.write(json.dumps({
                    "ok": False,
                    "error": "Agent Administrator mode mein nahi chal raha. PowerShell ko 'Run as Administrator' se open karke local_agent.py chalayein."
                }).encode("utf-8"))
                return

            try:
                raw_path = body.get("raw_path", "")
                valid_drives = {d["raw_path"]: d for d in get_drives(include_fixed=True)}
                if raw_path not in valid_drives:
                    self._set_headers(400)
                    self.wfile.write(json.dumps({
                        "ok": False,
                        "error": "Selected drive connected nahi hai ya C: system drive blocked hai."
                    }).encode("utf-8"))
                    return

                job_id = uuid.uuid4().hex[:10]
                with JOBS_LOCK:
                    JOBS[job_id] = {
                        "status": "running",
                        "stage": "Initializing read-only drive access...",
                        "percent": 0,
                        "detail": "Starting...",
                        "found_count": 0,
                        "logs": [],
                        "cancel_event": threading.Event(),
                        "file_paths": [],
                        "result": None,
                        "error": None,
                    }

                threading.Thread(
                    target=run_scan_job,
                    args=(job_id, body, valid_drives[raw_path]),
                    daemon=True,
                ).start()

                self._set_headers(200)
                self.wfile.write(json.dumps({"ok": True, "job_id": job_id}).encode("utf-8"))

            except Exception as e:
                traceback.print_exc()
                self._set_headers(500)
                self.wfile.write(json.dumps({"ok": False, "error": str(e)}).encode("utf-8"))

        elif parsed.path == "/cancel":
            job_id = body.get("job_id", "")
            with JOBS_LOCK:
                job = JOBS.get(job_id)
                if job and job["status"] == "running":
                    job["cancel_event"].set()
                    self._set_headers(200)
                    self.wfile.write(json.dumps({"ok": True, "message": "Cancel requested"}).encode("utf-8"))
                    return
            self._set_headers(404)
            self.wfile.write(json.dumps({"ok": False, "error": "Active job not found"}).encode("utf-8"))

        else:
            self._set_headers(404)
            self.wfile.write(json.dumps({"ok": False, "error": "Not found"}).encode("utf-8"))

    def log_message(self, format, *args):
        if args and "/progress" in str(args[0]):
            return
        print(f"[Agent] {args[0]}")


if __name__ == "__main__":
    print("=" * 60)
    print("🛡️  RecoShield Local Drive Agent (0-100% Progress + Previews)")
    print(f"🌐 Listening on: http://{HOST}:{PORT}")
    print(f"🔐 Admin Mode  : {'YES (Ready)' if is_admin() else 'NO (Please run PowerShell as Administrator!)'}")
    print("=" * 60)
    server = ThreadingHTTPServer((HOST, PORT), AgentHandler)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nAgent stopped.")