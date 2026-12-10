# RecoShield

**RecoShield** is a unified, open-source digital forensic file recovery and integrity verification web application. It analyzes read-only forensic disk images (`.img`) to recover deleted files without modifying the original source media.

## What RecoShield Does

- **Read-Only Forensic Analysis:** Safely inspects raw disk images (`.img`) formatted with **FAT32** or **NTFS** filesystems.
- **Metadata-Based Recovery (`pytsk3` / The Sleuth Kit):** Detects deleted directory entries and recovers intact files (`JPG`, `PNG`, `PDF`, `TXT`) with their original attributes where metadata is available.
- **Signature-Based File Carving (`Scalpel`):** Carves `JPG`, `PNG`, and `PDF` files from raw unallocated blocks when filesystem metadata is damaged or missing.
- **Integrity Verification (`SHA-256`):** Computes 64-character SHA-256 cryptographic hashes for every recovered file and supports comparison against reference hashes.
- **Structured Reporting & Web UI:** Provides an interactive **Streamlit** dashboard to upload disk images, view recovered artifacts, and export structured **CSV/PDF** reports.

## Tech Stack

- **Language:** Python 3
- **Web Interface:** Streamlit
- **Forensic Engines:** `pytsk3`, The Sleuth Kit (`sleuthkit`), `Scalpel`
- **Hashing & Reporting:** `hashlib` (SHA-256), `pandas`, `reportlab`
- **Environment:** Linux (Ubuntu) / Windows WSL (Ubuntu)

## Quick Setup & Run

Clone the repository and run the setup script to install all required Linux system tools (`sleuthkit`, `scalpel`, etc.) and Python dependencies automatically:

```bash
git clone [https://github.com/vaibhav9179/RecoShield.git](https://github.com/vaibhav9179/RecoShield.git)
cd RecoShield
./setup.sh
```

Activate the virtual environment before running any scripts:

```bash
source venv/bin/activate
```

### Running the Project

- **Run the `pytsk3` POC script:**
  ```bash
  python3 test_pytsk3.py
  ```
- **Launch the Streamlit Web App (once `app.py` is ready):**
  ```bash
  streamlit run app.py
  ```

## Note on Limitations

Recovery depends on whether deleted data blocks remain unallocated. Overwritten sectors, SSD TRIM/garbage collection, and heavily fragmented files during raw carving are expected forensic boundaries.
