import os
import pytsk3
from modules.integrity_verifier import IntegrityVerifier

class FilesystemAnalyzer:
    def __init__(self, image_path):
        self.image_path = image_path
        self.filesystem_type = "Unknown"

    def _detect_fs_type(self, fs_info):
        ftype = fs_info.info.ftype
        if ftype in (
            pytsk3.TSK_FS_TYPE_FAT12,
            pytsk3.TSK_FS_TYPE_FAT16,
            pytsk3.TSK_FS_TYPE_FAT32,
            pytsk3.TSK_FS_TYPE_FAT_DETECT,
        ):
            return "FAT32 / FAT"
        elif ftype in (pytsk3.TSK_FS_TYPE_NTFS, pytsk3.TSK_FS_TYPE_NTFS_DETECT):
            return "NTFS"
        return str(ftype)

    def recover_files(self, output_dir="Recovered_Files/filesystem"):
        os.makedirs(output_dir, exist_ok=True)
        recovered = []

        img_info = pytsk3.Img_Info(self.image_path)
        fs_info = pytsk3.FS_Info(img_info)
        self.filesystem_type = self._detect_fs_type(fs_info)

        root_dir = fs_info.open_dir(path="/")
        for entry in root_dir:
            if not entry.info.name or not entry.info.meta:
                continue

            filename = entry.info.name.name.decode("utf-8", errors="ignore")
            if filename in (".", "..") or filename.startswith("$"):
                continue

            name_unalloc = bool(entry.info.name.flags & pytsk3.TSK_FS_NAME_FLAG_UNALLOC)
            meta_unalloc = bool(entry.info.meta.flags & pytsk3.TSK_FS_META_FLAG_UNALLOC)
            is_regular = entry.info.meta.type == pytsk3.TSK_FS_META_TYPE_REG

            if (name_unalloc or meta_unalloc) and is_regular and entry.info.meta.size > 0:
                clean_name = filename.replace("/", "_").replace("\x00", "")
                out_path = os.path.join(output_dir, clean_name)

                # Duplicate name handle karo
                base, ext = os.path.splitext(clean_name)
                counter = 1
                while os.path.exists(out_path):
                    out_path = os.path.join(output_dir, f"{base}_{counter}{ext}")
                    counter += 1

                size = entry.info.meta.size
                offset = 0
                chunk_size = 1024 * 1024

                with open(out_path, "wb") as out_f:
                    while offset < size:
                        avail = min(chunk_size, size - offset)
                        data = entry.read_random(offset, avail)
                        if not data:
                            break
                        out_f.write(data)
                        offset += len(data)

                file_hash = IntegrityVerifier.calculate_hash(out_path)
                file_ext = ext.lstrip(".").upper() if ext else "UNKNOWN"

                recovered.append({
                    "File Name": os.path.basename(out_path),
                    "File Type": file_ext,
                    "Size (Bytes)": os.path.getsize(out_path),
                    "Recovery Method": "Filesystem Analysis (pytsk3)",
                    "SHA-256 Hash": file_hash,
                    "File Path": out_path,
                    "Status": "Recovered",
                })

        return self.filesystem_type, recovered
