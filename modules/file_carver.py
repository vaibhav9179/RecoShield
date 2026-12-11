import io
import os
from modules.integrity_verifier import IntegrityVerifier

try:
    from PIL import Image
    HAS_PIL = True
except ImportError:
    HAS_PIL = False

SIGNATURES = {
    "JPG": {
        "header": b"\xff\xd8\xff",
        "footer": b"\xff\xd9",
        "max_size": 15 * 1024 * 1024,  # 15 MB max per file
        "ext": ".jpg",
    },
    "PNG": {
        "header": b"\x89PNG\r\n\x1a\n",
        "footer": b"IEND\xaeB`\x82",
        "max_size": 15 * 1024 * 1024,  # 15 MB max per file
        "ext": ".png",
    },
    "PDF": {
        "header": b"%PDF-",
        "footer": b"%%EOF",
        "max_size": 30 * 1024 * 1024,  # 30 MB max per file
        "ext": ".pdf",
    },
}


class FileCarver:
    def __init__(self, source_path, config_path=None):
        self.source_path = source_path  # \\.\E: ya .img path

    def _is_valid_file(self, ftype, raw_bytes):
        """Check whether carved bytes actually form an openable, non-corrupted file."""
        if ftype in ("JPG", "PNG"):
            if not HAS_PIL:
                return True
            try:
                with Image.open(io.BytesIO(raw_bytes)) as img:
                    img.load()  # Actual pixel stream decode karke verify karta hai
                return True
            except Exception:
                return False

        if ftype == "PDF":
            return (b"xref" in raw_bytes or b"startxref" in raw_bytes) and b"/Page" in raw_bytes

        return True

    def carve_files(self, output_dir="Recovered_Files/carved", allowed_types=None, max_scan_mb=0):
        os.makedirs(output_dir, exist_ok=True)
        selected = [t.upper() for t in (allowed_types or ["JPG", "PNG", "PDF"]) if t.upper() in SIGNATURES]
        if not selected:
            return []

        chunk_size = 4 * 1024 * 1024  # 4 MB sector-aligned read
        max_scan_bytes = max_scan_mb * 1024 * 1024 if max_scan_mb > 0 else 0
        overlap_size = 64

        recovered = []
        file_counter = 0
        bytes_scanned = 0
        buffer = b""

        with open(self.source_path, "rb") as src:
            while True:
                chunk = src.read(chunk_size)
                eof = not chunk
                if not eof:
                    bytes_scanned += len(chunk)

                reached_limit = bool(max_scan_bytes and bytes_scanned >= max_scan_bytes)
                is_final_pass = eof or reached_limit

                data = buffer + chunk
                if not data:
                    break

                earliest_pending_start = len(data)

                for ftype in selected:
                    sig = SIGNATURES[ftype]
                    header = sig["header"]
                    footer = sig["footer"]
                    max_size = sig["max_size"]

                    search_pos = 0
                    while True:
                        start = data.find(header, search_pos)
                        if start == -1:
                            break

                        next_hdr = data.find(header, start + len(header))
                        limit = start + max_size
                        if next_hdr != -1 and next_hdr < limit:
                            limit = next_hdr

                        # Agar file abhi next 4 MB chunk mein continue ho rahi hai toh wait karo
                        if next_hdr == -1 and len(data) < limit and not is_final_pass:
                            if start < earliest_pending_start:
                                earliest_pending_start = start
                            break

                        # Next header se pehle aakhri footer (rfind) dhoondho
                        end = data.rfind(footer, start + len(header), min(len(data), limit))
                        if end != -1:
                            end_pos = end + len(footer)
                            carved_bytes = data[start:end_pos]

                            if 512 <= len(carved_bytes) <= max_size and self._is_valid_file(ftype, carved_bytes):
                                file_counter += 1
                                fname = f"carved_{file_counter:04d}{sig['ext']}"
                                out_path = os.path.join(output_dir, fname)

                                with open(out_path, "wb") as out_f:
                                    out_f.write(carved_bytes)

                                recovered.append({
                                    "File Name": fname,
                                    "File Type": ftype,
                                    "Size (Bytes)": len(carved_bytes),
                                    "Recovery Method": "Python Signature Carving",
                                    "SHA-256 Hash": IntegrityVerifier.calculate_hash(out_path),
                                    "File Path": out_path,
                                    "Status": "Recovered",
                                })
                            search_pos = end_pos
                        else:
                            search_pos = start + len(header)

                if is_final_pass:
                    break

                if earliest_pending_start < len(data):
                    buffer = data[earliest_pending_start:]
                else:
                    buffer = data[-overlap_size:] if len(data) >= overlap_size else data

        return recovered