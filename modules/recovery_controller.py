import os
from datetime import datetime
from modules.filesystem_analyzer import FilesystemAnalyzer
from modules.file_carver import FileCarver
from modules.integrity_verifier import IntegrityVerifier
from modules.report_generator import ReportGenerator

class RecoveryController:
    ALLOWED_EXT = (".img", ".dd", ".raw")

    def validate_input(self, source_path):
        # Direct Windows raw drive path (e.g., \\.\E:)
        if source_path.startswith("\\\\.\\"):
            return True, "Valid Windows physical/logical drive."

        if not os.path.exists(source_path):
            return False, "Selected image file does not exist."
        if not source_path.lower().endswith(self.ALLOWED_EXT):
            return False, "Unsupported format. Please upload a .img, .dd, or .raw file."
        if os.path.getsize(source_path) == 0:
            return False, "Uploaded disk image is empty."
        return True, "Valid forensic image."

    def execute_recovery(
        self,
        image_path,
        method="Both",
        reference_hashes=None,
        allowed_types=None,
        max_scan_mb=0,
        source_label=None,
    ):
        is_valid, msg = self.validate_input(image_path)
        if not is_valid:
            raise ValueError(msg)

        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        session_dir = os.path.join("Recovered_Files", f"session_{timestamp}")
        os.makedirs(session_dir, exist_ok=True)

        fs_type = "Not Analyzed"
        all_records = []
        errors = []

        if method in ("Filesystem Analysis (pytsk3)", "Both"):
            try:
                analyzer = FilesystemAnalyzer(image_path)
                fs_type, fs_records = analyzer.recover_files(
                    os.path.join(session_dir, "filesystem"),
                    allowed_types=allowed_types,
                )
                all_records.extend(fs_records)
            except Exception as e:
                fs_type = "Unavailable / Damaged"
                errors.append(f"Filesystem analysis skipped/failed: {e}")

        if method in ("Python Signature Carving", "Both"):
            try:
                carver = FileCarver(image_path)
                carved_records = carver.carve_files(
                    os.path.join(session_dir, "carved"),
                    allowed_types=allowed_types,
                    max_scan_mb=max_scan_mb,
                )
                all_records.extend(carved_records)
            except Exception as e:
                errors.append(f"File carving failed: {e}")

        for rec in all_records:
            rec["Hash Verification"] = IntegrityVerifier.compare_hash(
                rec["SHA-256 Hash"], reference_hashes
            )

        csv_path, pdf_path = None, None
        if all_records:
            reporter = ReportGenerator(report_dir="Reports")
            session_info = {
                "image_name": source_label or os.path.basename(image_path),
                "filesystem": fs_type,
                "method": method,
                "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            }
            csv_path = reporter.export_csv(all_records, timestamp)
            pdf_path = reporter.export_pdf(all_records, session_info, timestamp)

        return {
            "filesystem": fs_type,
            "records": all_records,
            "csv_report": csv_path,
            "pdf_report": pdf_path,
            "errors": errors,
        }