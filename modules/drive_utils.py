import ctypes
import psutil

def is_admin():
    """Check if running with Windows Administrator privileges."""
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False

def get_available_drives():
    """Return list of connected drives formatted for UI dropdown."""
    drives = []
    for part in psutil.disk_partitions(all=False):
        drive_letter = part.device.rstrip("\\")  # e.g., "E:"
        is_removable = "removable" in part.opts.lower()
        try:
            usage = psutil.disk_usage(part.mountpoint)
            total_gb = usage.total / (1024 ** 3)
            size_str = f"{total_gb:.2f} GB"
        except Exception:
            size_str = "Unknown Size"

        tag = "🔌 USB / Removable" if is_removable else "💻 Local Disk"
        label = f"{drive_letter} — {tag} ({part.fstype or 'RAW'}, {size_str})"
        drives.append({
            "label": label,
            "letter": drive_letter,
            "raw_path": f"\\\\.\\{drive_letter}",  # e.g., \\.\E:
            "fstype": part.fstype or "Unknown",
            "is_removable": is_removable,
        })

    # USB drives ko list mein sabse upar rakho
    drives.sort(key=lambda d: (not d["is_removable"], d["letter"]))
    return drives