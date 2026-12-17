import inspect
import os
import zipfile
from datetime import datetime
from modules.filesystem_analyzer import FilesystemAnalyzer
from modules.file_carver import FileCarver
from modules.integrity_verifier import IntegrityVerifier
from modules.report_generator import ReportGenerator


class RecoveryController:
    DISK_EXT = (".img", ".dd", ".raw", ".001", ".bin", ".vhd")
    ALLOWED_EXT = DISK_EXT + (".zip",)

    @staticmethod
    def _emit(callback, **kwargs):
        if not callback:
            return
        try:
            callback(**kwargs)
        except TypeError:
            fallback = {k: v for k, v in kwargs.items() if k in ("stage", "found_file")}
            if fallback:
                try:
                    callback(**fallback)
                except Exception:
                    pass

    def validate_input(self, source_path):
        # Direct Windows raw drive path (e.g., \\.\E:)
        if source_path.startswith("\\\\.\\"):
            if os.name != "nt":
                return False, "Direct physical drive access is only supported on local Windows."
            return True, "Valid Windows physical/logical drive."

        if not os.path.exists(source_path):
            return False, "Selected image file does not exist."
        if not source_path.lower().endswith(self.ALLOWED_EXT):
            return False, "Unsupported format. Allowed: .img, .dd, .raw, .001, .bin, .vhd, .zip"
        if os.path.getsize(source_path) == 0:
            return False, "Uploaded disk image is empty."
        return True, "Valid forensic image."

    def _prepare_source(self, source_path, session_dir):
        if not source_path.lower().endswith(".zip"):
            return source_path

        extract_dir = os.path.join(session_dir, "extracted")
        os.makedirs(extract_dir, exist_ok=True)

        with zipfile.ZipFile(source_path, "r") as zf:
            zf.extractall(extract_dir)

        candidates = []
        for root, _, files in os.walk(extract_dir):
            for fname in files:
                if fname.lower().endswith(self.DISK_EXT):
                    full_p = os.path.join(root, fname)
                    candidates.append((os.path.getsize(full_p), full_p))

        if not candidates:
            raise ValueError("ZIP file ke andar koi valid disk image (.img/.dd/.raw/.vhd) nahi mili.")

        candidates.sort(reverse=True)
        return candidates[0][1]

    def execute_recovery(
        self,
        image_path,
        method="Both",
        reference_hashes=None,
        allowed_types=None,
        max_scan_mb=0,
        source_label=None,
        progress_callback=None,
        cancel_event=None,
    ):
        # Stage 1: Input Validation & Preparation (0 -> 10%)
        self._emit(
            progress_callback,
            stage="1/4 • Validating & Preparing Input...",
            percent=2,
            detail="Checking disk image...",
        )

        is_valid, msg = self.validate_input(image_path)
        if not is_valid:
            raise ValueError(msg)

        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        session_dir = os.path.join("Recovered_Files", f"session_{timestamp}")
        os.makedirs(session_dir, exist_ok=True)

        scan_target = self._prepare_source(image_path, session_dir)
        self._emit(
            progress_callback,
            stage="1/4 • Input Ready",
            percent=10,
            detail=f"Target: {source_label or os.path.basename(scan_target)}",
        )

        fs_type = "Not Analyzed"
        all_records = []
        errors = []

        run_tsk = method in ("Filesystem Analysis (pytsk3)", "Both")
        run_carve = method in ("Python Signature Carving", "Both")

        # Stage 2: Filesystem Analysis (pytsk3)
        if run_tsk and not (cancel_event and cancel_event.is_set()):
            tsk_end = 25 if run_carve else 85
            self._emit(
                progress_callback,
                stage="2/4 • Scanning Deleted Metadata (pytsk3)...",
                percent=12,
                detail="Reading filesystem directory entries...",
            )
            try:
                analyzer = FilesystemAnalyzer(scan_target)
                sig = inspect.signature(analyzer.recover_files)
                if "progress_callback" in sig.parameters:
                    fs_type, fs_records = analyzer.recover_files(
                        os.path.join(session_dir, "filesystem"),
                        allowed_types=allowed_types,
                        progress_callback=progress_callback,
                    )
                else:
                    fs_type, fs_records = analyzer.recover_files(
                        os.path.join(session_dir, "filesystem"),
                        allowed_types=allowed_types,
                    )
                    for r in fs_records:
                        kb = round(r.get("Size (Bytes)", 0) / 1024, 1)
                        self._emit(
                            progress_callback,
                            found_file=f"[✓] pytsk3: {r['File Name']} ({kb} KB)",
                        )
                all_records.extend(fs_records)
            except Exception as e:
                fs_type = "Unavailable / Damaged"
                errors.append(f"Filesystem analysis skipped/failed: {e}")

            self._emit(
                progress_callback,
                stage="2/4 • Metadata Scan Complete",
                percent=tsk_end,
                detail=f"Detected FS: {fs_type}",
            )

        # Stage 3: Raw Signature Carving (25 -> 85% ya 10 -> 85%)
        if run_carve and not (cancel_event and cancel_event.is_set()):
            carve_range = (25, 85) if run_tsk else (10, 85)
            self._emit(
                progress_callback,
                stage="3/4 • Starting Signature Carving...",
                percent=carve_range[0],
                detail="Scanning raw sectors...",
            )
            try:
                carver = FileCarver(scan_target)
                carved_records = carver.carve_files(
                    os.path.join(session_dir, "carved"),
                    allowed_types=allowed_types,
                    max_scan_mb=max_scan_mb,
                    progress_callback=progress_callback,
                    cancel_event=cancel_event,
                    progress_range=carve_range,
                )
                all_records.extend(carved_records)
            except Exception as e:
                errors.append(f"File carving failed: {e}")

        # Stage 4: SHA-256 Verification & Report Generation (85 -> 100%)
        self._emit(
            progress_callback,
            stage="4/4 • Verifying SHA-256 Hashes...",
            percent=88,
            detail=f"Checking {len(all_records)} recovered file(s)...",
        )

        total_r = max(1, len(all_records))
        for idx, rec in enumerate(all_records):
            rec["Hash Verification"] = IntegrityVerifier.compare_hash(
                rec["SHA-256 Hash"], reference_hashes
            )
            pct = 88 + int(((idx + 1) / total_r) * 7)  # 88 -> 95%
            self._emit(progress_callback, percent=pct)

        csv_path, pdf_path = None, None
        if all_records:
            self._emit(
                progress_callback,
                stage="4/4 • Generating CSV & PDF Reports...",
                percent=96,
                detail="Exporting forensic reports...",
            )
            reporter = ReportGenerator(report_dir="Reports")
            session_info = {
                "image_name": source_label or os.path.basename(image_path),
                "filesystem": fs_type,
                "method": method,
                "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            }
            csv_path = reporter.export_csv(all_records, timestamp)
            pdf_path = reporter.export_pdf(all_records, session_info, timestamp)

        self._emit(
            progress_callback,
            stage="Scan Complete!",
            percent=100,
            detail=f"Done • {len(all_records)} file(s) recovered",
        )

        return {
            "filesystem": fs_type,
            "records": all_records,
            "csv_report": csv_path,
            "pdf_report": pdf_path,
            "errors": errors,
        }