import os
import sys
import hashlib
import pytsk3

def get_sha256(file_path):
    sha256 = hashlib.sha256()
    with open(file_path, "rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            sha256.update(chunk)
    return sha256.hexdigest()

def detect_ext(header_bytes):
    if header_bytes.startswith(b"\xff\xd8\xff"):
        return ".jpg"
    elif header_bytes.startswith(b"\x89PNG\r\n\x1a\n"):
        return ".png"
    elif header_bytes.startswith(b"%PDF"):
        return ".pdf"
    return ".txt"

def save_tsk_file(tsk_file, out_path):
    size = tsk_file.info.meta.size
    offset = 0
    chunk_size = 1024 * 1024
    with open(out_path, "wb") as out_f:
        while offset < size:
            to_read = min(chunk_size, size - offset)
            data = tsk_file.read_random(offset, to_read)
            if not data:
                break
            out_f.write(data)
            offset += len(data)

def recover_deleted_files(image_path, output_dir="Recovered_Files"):
    if not os.path.exists(image_path):
        print(f"Error: '{image_path}' nahi mili.")
        return

    os.makedirs(output_dir, exist_ok=True)
    img = pytsk3.Img_Info(image_path)
    fs = pytsk3.FS_Info(img)

    print(f"\n[+] Image: {image_path}")
    print(f"[+] Detected Filesystem Type: {fs.info.ftype}")
    print("-" * 70)

    seen_inodes = set()
    recovered_count = 0

    # 1. Directory scan (FAT32 + intact directory entries)
    try:
        for entry in fs.open_dir(path="/"):
            if not entry.info.name or not entry.info.meta:
                continue
            raw_name = entry.info.name.name.decode("utf-8", errors="replace")
            if raw_name in [".", ".."] or raw_name.startswith("$"):
                continue

            inode = entry.info.meta.addr
            is_deleted = bool(entry.info.name.flags & pytsk3.TSK_FS_NAME_FLAG_UNALLOC) or \
                         bool(entry.info.meta.flags & pytsk3.TSK_FS_META_FLAG_UNALLOC)
            is_reg = (entry.info.meta.type == pytsk3.TSK_FS_META_TYPE_REG)

            if is_deleted and is_reg and entry.info.meta.size > 0 and inode not in seen_inodes:
                safe_name = "".join(c if c.isalnum() or c in "._-" else "_" for c in raw_name)
                out_path = os.path.join(output_dir, f"{inode}_{safe_name}")
                save_tsk_file(entry, out_path)
                seen_inodes.add(inode)
                recovered_count += 1
                print(f"[RECOVERED] {safe_name} ({entry.info.meta.size} bytes)")
                print(f"   Saved to : {out_path}")
                print(f"   SHA-256  : {get_sha256(out_path)}\n")
    except Exception:
        pass

    # 2. Direct MFT / Inode scan (NTFS deleted entries ke liye)
    if fs.info.ftype in (pytsk3.TSK_FS_TYPE_NTFS, pytsk3.TSK_FS_TYPE_NTFS_DETECT):
        for inode in range(24, fs.info.last_inum + 1):
            if inode in seen_inodes:
                continue
            try:
                f = fs.open_meta(inode=inode)
                if not f.info.meta:
                    continue
                is_deleted = bool(f.info.meta.flags & pytsk3.TSK_FS_META_FLAG_UNALLOC)
                is_reg = (f.info.meta.type == pytsk3.TSK_FS_META_TYPE_REG)
                if is_deleted and is_reg and f.info.meta.size > 0:
                    header = f.read_random(0, min(16, f.info.meta.size))
                    ext = detect_ext(header)
                    out_path = os.path.join(output_dir, f"mft_{inode}{ext}")
                    save_tsk_file(f, out_path)
                    seen_inodes.add(inode)
                    recovered_count += 1
                    print(f"[RECOVERED via MFT] mft_{inode}{ext} ({f.info.meta.size} bytes)")
                    print(f"   Saved to : {out_path}")
                    print(f"   SHA-256  : {get_sha256(out_path)}\n")
            except Exception:
                continue

    if recovered_count == 0:
        print("Koi deleted file metadata se recover nahi hui.")
    else:
        print(f"Total {recovered_count} files recover hui hain -> '{output_dir}/'")

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python3 test_pytsk3.py <image_file.img>")
        sys.exit(1)
    img_file = sys.argv[1]
    folder_name = os.path.splitext(os.path.basename(img_file))[0]
    recover_deleted_files(img_file, output_dir=f"Recovered_Files/{folder_name}")
