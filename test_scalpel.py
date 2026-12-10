import os
import sys
import shutil
import hashlib
import subprocess

def get_sha256(file_path):
    sha256 = hashlib.sha256()
    with open(file_path, "rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            sha256.update(chunk)
    return sha256.hexdigest()

def carve_files(image_path, config_path="scalpel.conf", output_dir="Recovered_Files/carved"):
    if not os.path.exists(image_path):
        print(f"Error: '{image_path}' nahi mili.")
        return

    # Purana folder saaf karo taaki Scalpel error na de
    if os.path.exists(output_dir):
        shutil.rmtree(output_dir)

    print(f"[+] Running Scalpel carving on {image_path}...")
    result = subprocess.run(
        ["scalpel", "-c", config_path, "-o", output_dir, image_path],
        capture_output=True,
        text=True
    )

    if result.returncode != 0:
        print("Scalpel Error:", result.stderr)
        return

    carved_files = []
    for root, _, files in os.walk(output_dir):
        for fname in files:
            if fname == "audit.txt":
                continue
            fpath = os.path.join(root, fname)
            size = os.path.getsize(fpath)
            if size > 0:
                carved_files.append((fname, fpath, size, get_sha256(fpath)))

    if not carved_files:
        print("[-] Koi file carve nahi hui.")
    else:
        print(f"\n[✓] Total {len(carved_files)} files carve hui hain:\n")
        for fname, fpath, size, fhash in carved_files:
            print(f"[CARVED] {fname} ({size} bytes)")
            print(f"   Path   : {fpath}")
            print(f"   SHA-256: {fhash}\n")

if __name__ == "__main__":
    img = sys.argv[1] if len(sys.argv) > 1 else "test_fat32.img"
    carve_files(img)
