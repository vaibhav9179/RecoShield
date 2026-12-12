import ctypes
import os
import psutil


def is_admin():
    if os.name != "nt":
        return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def get_available_drives():
    """Return ONLY connected removable USB Pen Drives (internal hard drives excluded)."""
    if os.name != "nt":
        return []

    drives = []
    for part in psutil.disk_partitions(all=False):
        drive_letter = part.device.rstrip("\\")
        if drive_letter.upper() == "C:":
            continue
        if "removable" not in part.opts.lower():
            continue

        try:
            usage = psutil.disk_usage(part.mountpoint)
            size_str = f"{usage.total / (1024 ** 3):.2f} GB"
        except Exception:
            size_str = "Unknown Size"

        drives.append({
            "label": f"{drive_letter} — 🔌 Pen Drive ({part.fstype or 'RAW'}, {size_str})",
            "letter": drive_letter,
            "raw_path": f"\\\\.\\{drive_letter}",
            "fstype": part.fstype or "Unknown",
            "is_removable": True,
        })

    drives.sort(key=lambda d: d["letter"])
    return drives