import os
import shutil
import subprocess
from modules.integrity_verifier import IntegrityVerifier

class FileCarver:
    def __init__(self, image_path, config_path="scalpel.conf"):
        self.image_path = image_path
        self.config_path = config_path

    def carve_files(self, output_dir="Recovered_Files/carved"):
        if os.path.exists(output_dir):
            shutil.rmtree(output_dir)

        result = subprocess.run(
            ["scalpel", "-c", self.config_path, "-o", output_dir, self.image_path],
            capture_output=True,
            text=True,
        )

        if result.returncode != 0:
            raise RuntimeError(f"Scalpel failed: {result.stderr}")

        carved = []
        for root, _, files in os.walk(output_dir):
            for fname in files:
                if fname == "audit.txt":
                    continue
                fpath = os.path.join(root, fname)
                size = os.path.getsize(fpath)
                if size > 0:
                    _, ext = os.path.splitext(fname)
                    carved.append({
                        "File Name": fname,
                        "File Type": ext.lstrip(".").upper() if ext else "UNKNOWN",
                        "Size (Bytes)": size,
                        "Recovery Method": "File Carving (Scalpel)",
                        "SHA-256 Hash": IntegrityVerifier.calculate_hash(fpath),
                        "File Path": fpath,
                        "Status": "Carved",
                    })
        return carved
