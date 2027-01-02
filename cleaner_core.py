"""
cleaner_core.py - Core Engine for CleanPC Master
Provides system analysis, junk scanning, multi-stage duplicate detection,
large file discovery, and safe Windows deletion APIs.
"""

import os
import sys
import time
import json
import stat
import shutil
import hashlib
import ctypes
import datetime
import threading
import subprocess
from pathlib import Path
from ctypes import wintypes
from concurrent.futures import ThreadPoolExecutor, as_completed
import re
import glob
import fnmatch
import socket

# Fix Windows console UTF-8 encoding
if sys.platform == "win32":
    try:
        sys.stdout.reconfigure(encoding='utf-8', errors='replace')
        sys.stderr.reconfigure(encoding='utf-8', errors='replace')
    except Exception:
        pass

def run_powershell_hidden(script: str, timeout: int = 8) -> str:
    """Run PowerShell command completely hidden with NO console window flashing."""
    try:
        flags = subprocess.CREATE_NO_WINDOW if hasattr(subprocess, 'CREATE_NO_WINDOW') else 0x08000000
        startupinfo = None
        if os.name == 'nt':
            startupinfo = subprocess.STARTUPINFO()
            startupinfo.dwFlags |= subprocess.STARTF_USESHOWWINDOW
            startupinfo.wShowWindow = 0  # SW_HIDE

        res = subprocess.run(
            ['powershell', '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-Command', script],
            capture_output=True,
            text=True,
            timeout=timeout,
            creationflags=flags,
            startupinfo=startupinfo
        )
        return res.stdout.strip() if res.returncode == 0 else ""
    except Exception:
        return ""

# -----------------------------------------------------------------------------
# Windows API Definitions via ctypes
# -----------------------------------------------------------------------------

class SHFILEOPSTRUCT(ctypes.Structure):
    _fields_ = [
        ('hwnd', wintypes.HWND),
        ('wFunc', wintypes.UINT),
        ('pFrom', wintypes.LPCWSTR),
        ('pTo', wintypes.LPCWSTR),
        ('fFlags', wintypes.WORD),
        ('fAnyOperationsAborted', wintypes.BOOL),
        ('hNameMappings', wintypes.LPVOID),
        ('lpszProgressTitle', wintypes.LPCWSTR)
    ]

class SHQUERYRBINFO(ctypes.Structure):
    _fields_ = [
        ('cbSize', wintypes.DWORD),
        ('i64Size', ctypes.c_int64),
        ('i64NumItems', ctypes.c_int64)
    ]

FO_DELETE = 0x0003
FOF_ALLOWUNDO = 0x0040
FOF_NOCONFIRMATION = 0x0010
FOF_SILENT = 0x0004
FOF_NOERRORUI = 0x0400

SHERB_NOCONFIRMATION = 0x00000001
SHERB_NOPROGRESSUI = 0x00000002
SHERB_NOSOUND = 0x00000004

def is_admin() -> bool:
    """Check if current process has Administrator privileges."""
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False

def format_bytes(bytes_num: int) -> str:
    """Format bytes into readable string (B, KB, MB, GB, TB)."""
    if bytes_num < 0:
        return "0 B"
    for unit in ['B', 'KB', 'MB', 'GB', 'TB', 'PB']:
        if bytes_num < 1024.0 or unit == 'PB':
            return f"{bytes_num:.2f} {unit}"
        bytes_num /= 1024.0
    return f"{bytes_num:.2f} B"

def _co_init_sta():
    """Initialize COM STA on the current worker thread for Shell APIs."""
    try:
        hr = ctypes.windll.ole32.CoInitializeEx(None, 0x2)
        return hr in (0, 1)
    except Exception:
        return False

def _co_uninit(need_uninit: bool):
    if need_uninit:
        try:
            ctypes.windll.ole32.CoUninitialize()
        except Exception:
            pass

def send_to_recycle_bin(path: str) -> bool:
    """Send a file or folder to the Windows Recycle Bin."""
    if not os.path.exists(path):
        return True
    need_uninit = _co_init_sta()
    try:
        shfs = SHFILEOPSTRUCT()
        shfs.hwnd = None
        shfs.wFunc = FO_DELETE
        # pFrom must be double-null terminated
        abs_path = os.path.abspath(path)
        shfs.pFrom = abs_path + '\0\0'
        shfs.pTo = None
        shfs.fFlags = FOF_ALLOWUNDO | FOF_NOCONFIRMATION | FOF_SILENT | FOF_NOERRORUI
        result = ctypes.windll.shell32.SHFileOperationW(ctypes.byref(shfs))
        return result == 0
    except Exception as e:
        print(f"[Error] send_to_recycle_bin for {path}: {e}")
        return False
    finally:
        _co_uninit(need_uninit)

def send_to_recycle_bin_batch(paths: list) -> bool:
    """Send multiple files/folders to the Windows Recycle Bin in a single Shell call."""
    abs_paths = [os.path.abspath(p) for p in paths if os.path.exists(p)]
    if not abs_paths:
        return True
    need_uninit = _co_init_sta()
    try:
        joined = '\0'.join(abs_paths) + '\0\0'
        buf = ctypes.create_unicode_buffer(joined)
        shfs = SHFILEOPSTRUCT()
        shfs.hwnd = None
        shfs.wFunc = FO_DELETE
        shfs.pFrom = ctypes.cast(buf, wintypes.LPCWSTR)
        shfs.pTo = None
        shfs.fFlags = FOF_ALLOWUNDO | FOF_NOCONFIRMATION | FOF_SILENT | FOF_NOERRORUI
        result = ctypes.windll.shell32.SHFileOperationW(ctypes.byref(shfs))
        return result == 0 and not shfs.fAnyOperationsAborted
    except Exception as e:
        print(f"[Error] send_to_recycle_bin_batch ({len(abs_paths)} items): {e}")
        return False
    finally:
        _co_uninit(need_uninit)

def permanent_delete(path: str) -> bool:
    """Permanently delete a file or directory, handling read-only permissions on Windows."""
    try:
        if os.path.isfile(path) or os.path.islink(path):
            try:
                os.chmod(path, stat.S_IWRITE)
            except Exception:
                pass
            os.remove(path)
            return True
        elif os.path.isdir(path):
            def _remove_readonly(func, p, excinfo):
                try:
                    os.chmod(p, stat.S_IWRITE)
                    func(p)
                except Exception:
                    pass
            shutil.rmtree(path, onerror=_remove_readonly)
            return True
    except Exception as e:
        print(f"[Error] permanent_delete for {path}: {e}")
        return False
    return False

def delete_files(paths: list, use_recycle_bin: bool = True) -> dict:
    """Delete a list of files either permanently or via Recycle Bin."""
    deleted_count = 0
    freed_bytes = 0
    errors = []
    actually_deleted = []
    
    for p in paths:
        if not os.path.exists(p):
            # Already deleted or not found: track so UI removes it
            actually_deleted.append(p)
            continue
        try:
            sz = os.path.getsize(p) if os.path.isfile(p) else 0
            ok = False
            if use_recycle_bin:
                ok = send_to_recycle_bin(p)
                # Fallback to permanent delete if recycle bin failed (e.g. drive without recycle bin)
                if not ok:
                    ok = permanent_delete(p)
            else:
                ok = permanent_delete(p)

            if ok:
                deleted_count += 1
                freed_bytes += sz
                actually_deleted.append(p)
            else:
                errors.append(f"Không thể xóa: {p}")
        except Exception as e:
            errors.append(f"{p}: {str(e)}")
            
    # Automatically prune deleted files from active duplicate scanner results
    if actually_deleted:
        try:
            duplicate_scanner.remove_deleted_files(actually_deleted)
        except Exception as e:
            print(f"[Warning] Failed to prune duplicate scanner: {e}")

    return {
        "success": True,
        "deleted_count": deleted_count,
        "freed_bytes": freed_bytes,
        "freed_formatted": format_bytes(freed_bytes),
        "errors": errors,
        "actually_deleted": actually_deleted
    }

def empty_recycle_bin(drive_root: str = None) -> bool:
    """Empty the Windows Recycle Bin for a specific drive or all drives."""
    try:
        flags = SHERB_NOCONFIRMATION | SHERB_NOPROGRESSUI | SHERB_NOSOUND
        res = ctypes.windll.shell32.SHEmptyRecycleBinW(None, drive_root, flags)
        return res == 0
    except Exception as e:
        print(f"[Error] empty_recycle_bin: {e}")
        return False

def get_recycle_bin_info(drive_root: str) -> dict:
    """Query item count and total size in Recycle Bin for given drive root (e.g. 'C:\\')."""
    try:
        rbinfo = SHQUERYRBINFO()
        rbinfo.cbSize = ctypes.sizeof(SHQUERYRBINFO)
        res = ctypes.windll.shell32.SHQueryRecycleBinW(drive_root, ctypes.byref(rbinfo))
        if res == 0:
            return {
                "items": rbinfo.i64NumItems,
                "size_bytes": rbinfo.i64Size,
                "size_formatted": format_bytes(rbinfo.i64Size)
            }
    except Exception as e:
        print(f"[Warning] get_recycle_bin_info failed for {drive_root}: {e}")
    return {"items": 0, "size_bytes": 0, "size_formatted": "0 B"}

# -----------------------------------------------------------------------------
# System & Drive Information
# -----------------------------------------------------------------------------

_cached_drive_hardware = None
_drive_hw_lock = threading.Lock()
_drive_hw_loading = False

def _fetch_drive_hardware_map_sync() -> dict:
    """Fetch Drive Letter -> physical disk model & media type via one PowerShell call."""
    mapping = {}
    try:
        ps_script = (
            "@{ "
            "parts = @(Get-Partition | Where-Object DriveLetter | Select-Object DriveLetter, DiskNumber); "
            "disks = @(Get-PhysicalDisk | Select-Object DeviceId, FriendlyName, MediaType, BusType) "
            "} | ConvertTo-Json -Depth 3 -Compress"
        )
        out = run_powershell_hidden(ps_script, timeout=6)
        payload = json.loads(out) if out else {}
        parts = payload.get('parts') or []
        disks = payload.get('disks') or []
        if isinstance(parts, dict): parts = [parts]
        if isinstance(disks, dict): disks = [disks]

        disk_dict = {str(d.get('DeviceId', '')): d for d in disks}
        for p in parts:
            dl = str(p.get('DriveLetter', '')).upper()
            if not dl:
                continue
            dnum = str(p.get('DiskNumber', ''))
            dinfo = disk_dict.get(dnum, {})
            model = str(dinfo.get('FriendlyName') or '').strip() or f'Ổ đĩa {dl}:'
            mtype = str(dinfo.get('MediaType') or '').strip() or 'SSD'
            btype = str(dinfo.get('BusType') or '').strip()
            full_type = f"{btype} {mtype}".strip() if btype and btype != 'Unknown' else mtype

            mapping[dl] = {
                'name': model,
                'media_type': full_type,
                'disk_number': dnum
            }
    except Exception as e:
        print(f"[Warning] get_drive_hardware_map failed: {e}")
    return mapping

def warmup_drive_hardware_map_async():
    """Populate drive hardware metadata in a background thread so startup never blocks."""
    global _drive_hw_loading
    with _drive_hw_lock:
        if _cached_drive_hardware is not None or _drive_hw_loading:
            return
        _drive_hw_loading = True

    def _worker():
        global _cached_drive_hardware, _drive_hw_loading
        try:
            mapping = _fetch_drive_hardware_map_sync()
            with _drive_hw_lock:
                _cached_drive_hardware = mapping
        finally:
            with _drive_hw_lock:
                _drive_hw_loading = False

    threading.Thread(target=_worker, daemon=True).start()

def get_drive_hardware_map(wait: bool = False) -> dict:
    """Accurately maps Drive Letters (C, D, etc.) to physical disk models & media types."""
    global _cached_drive_hardware
    if _cached_drive_hardware is not None:
        return _cached_drive_hardware

    if not wait:
        warmup_drive_hardware_map_async()
        return {}

    mapping = _fetch_drive_hardware_map_sync()
    with _drive_hw_lock:
        _cached_drive_hardware = mapping
    return mapping

def _get_volume_label(root: str, fallback: str) -> str:
    """Fast Win32 GetVolumeInformationW lookup for drive label without PowerShell."""
    try:
        vol_buf = ctypes.create_unicode_buffer(261)
        ok = ctypes.windll.kernel32.GetVolumeInformationW(
            root, vol_buf, 261, None, None, None, None, 0
        )
        if ok and vol_buf.value.strip():
            return vol_buf.value.strip()
    except Exception:
        pass
    return fallback

def get_system_drives() -> list:
    """Retrieve all fixed filesystem drives with storage statistics and physical disk info."""
    drives = []
    hw_map = get_drive_hardware_map(wait=False)
    
    # Check drive letters from A to Z using Windows kernel32 GetDriveTypeW
    # 3 = DRIVE_FIXED, 2 = DRIVE_REMOVABLE
    for letter in "CDEFGHIJKLMNOPQRSTUVWXYZ":
        root = f"{letter}:\\"
        drive_type = ctypes.windll.kernel32.GetDriveTypeW(root)
        if drive_type in (3, 2):
            free_bytes = ctypes.c_ulonglong()
            total_bytes = ctypes.c_ulonglong()
            total_free_bytes = ctypes.c_ulonglong()
            ret = ctypes.windll.kernel32.GetDiskFreeSpaceExW(
                root,
                ctypes.byref(free_bytes),
                ctypes.byref(total_bytes),
                ctypes.byref(total_free_bytes)
            )
            if ret != 0 and total_bytes.value > 0:
                tot = total_bytes.value
                fre = free_bytes.value
                usd = tot - fre
                pct = round((usd / tot) * 100, 1)
                
                # Check recycle bin
                rb = get_recycle_bin_info(root)
                
                # Match physical disk name/type accurately from partition mapping (or fast Win32 label while warming up)
                hw_info = hw_map.get(letter, {})
                friendly_name = hw_info.get('name') or _get_volume_label(root, f"Ổ đĩa {letter}:")
                media_type = hw_info.get('media_type') or ("Local Disk" if drive_type == 3 else "Removable")

                drives.append({
                    "letter": letter,
                    "root": root,
                    "name": friendly_name,
                    "media_type": media_type,
                    "total_bytes": tot,
                    "free_bytes": fre,
                    "used_bytes": usd,
                    "used_percent": pct,
                    "total_formatted": format_bytes(tot),
                    "free_formatted": format_bytes(fre),
                    "used_formatted": format_bytes(usd),
                    "recycle_bin": rb
                })
    return drives

def get_system_overview() -> dict:
    """Compile comprehensive system hardware and storage overview."""
    drives = get_system_drives()
    total_space = sum(d["total_bytes"] for d in drives)
    used_space = sum(d["used_bytes"] for d in drives)
    free_space = sum(d["free_bytes"] for d in drives)
    total_rb_items = sum(d["recycle_bin"]["items"] for d in drives)
    total_rb_bytes = sum(d["recycle_bin"]["size_bytes"] for d in drives)
    
    return {
        "admin": is_admin(),
        "drives": drives,
        "total_space": total_space,
        "total_space_formatted": format_bytes(total_space),
        "used_space": used_space,
        "used_space_formatted": format_bytes(used_space),
        "free_space": free_space,
        "free_space_formatted": format_bytes(free_space),
        "overall_used_percent": round((used_space / total_space) * 100, 1) if total_space > 0 else 0,
        "recycle_bin": {
            "total_items": total_rb_items,
            "total_bytes": total_rb_bytes,
            "total_formatted": format_bytes(total_rb_bytes)
        },
        "timestamp": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    }

# -----------------------------------------------------------------------------
# System Junk Scanner & Cleaner
# -----------------------------------------------------------------------------

_WINDIR = os.environ.get('WINDIR', os.environ.get('SystemRoot', r'C:\Windows'))
_LOCALAPPDATA = os.environ.get('LOCALAPPDATA', '')
_USERPROFILE = os.environ.get('USERPROFILE', '')
_PROGRAMDATA = os.environ.get('ProgramData', os.environ.get('ALLUSERSPROFILE', r'C:\ProgramData'))

JUNK_CATEGORIES = [
    {
        "id": "user_temp",
        "name": "Tệp tạm Người dùng (User Temp)",
        "description": "File tạm sinh ra từ các phần mềm đang hoặc đã chạy trong thư mục cá nhân (%TEMP%).",
        "safety": "high",
        "default_checked": True,
        "paths": [
            os.environ.get('TEMP', ''),
            os.environ.get('TMP', ''),
            os.path.join(_LOCALAPPDATA, 'Temp') if _LOCALAPPDATA else ''
        ],
        "file_patterns": ["*"]
    },
    {
        "id": "windows_temp",
        "name": "Tệp tạm Hệ thống (Windows Temp)",
        "description": "File tạm của dịch vụ hệ điều hành Windows (%WINDIR%\\Temp).",
        "safety": "medium",
        "default_checked": True,
        "paths": [os.path.join(_WINDIR, 'Temp')],
        "file_patterns": ["*"]
    },
    {
        "id": "crash_dumps",
        "name": "Báo cáo lỗi & Crash Dumps (*.dmp, WER)",
        "description": "Bản ghi sự cố phần mềm khi ứng dụng hoặc hệ thống bị sập (Minidump, WER).",
        "safety": "high",
        "default_checked": True,
        "paths": [
            os.path.join(_LOCALAPPDATA, 'CrashDumps') if _LOCALAPPDATA else '',
            os.path.join(_LOCALAPPDATA, r'Microsoft\Windows\WER\ReportArchive') if _LOCALAPPDATA else '',
            os.path.join(_LOCALAPPDATA, r'Microsoft\Windows\WER\ReportQueue') if _LOCALAPPDATA else '',
            os.path.join(_PROGRAMDATA, r'Microsoft\Windows\WER\ReportArchive') if _PROGRAMDATA else '',
            os.path.join(_PROGRAMDATA, r'Microsoft\Windows\WER\ReportQueue') if _PROGRAMDATA else '',
            os.path.join(_WINDIR, 'Minidump'),
        ],
        "file_patterns": ["*.dmp", "*.wer", "*.tmp", "*.hdmp", "*.mdmp"]
    },
    {
        "id": "thumbnail_cache",
        "name": "Bộ nhớ đệm Hình thu nhỏ (Thumbnail Cache)",
        "description": "Bộ nhớ đệm ảnh thumbnail của Windows Explorer (sẽ tự động tái tạo khi cần).",
        "safety": "high",
        "default_checked": True,
        "paths": [
            os.path.join(_LOCALAPPDATA, r'Microsoft\Windows\Explorer') if _LOCALAPPDATA else '',
            os.path.join(_LOCALAPPDATA, 'IconCache.db') if _LOCALAPPDATA else ''
        ],
        "file_patterns": ["thumbcache_*.db", "iconcache_*.db", "IconCache.db"]
    },
    {
        "id": "chrome_cache",
        "name": "Bộ nhớ đệm Google Chrome",
        "description": "Tệp đệm hình ảnh, script duyệt web Google Chrome. Không xóa mật khẩu hay cookie.",
        "safety": "high",
        "default_checked": True,
        "paths": [
            os.path.join(_LOCALAPPDATA, r'Google\Chrome\User Data\*\Cache\Cache_Data') if _LOCALAPPDATA else '',
            os.path.join(_LOCALAPPDATA, r'Google\Chrome\User Data\*\Code Cache') if _LOCALAPPDATA else '',
            os.path.join(_LOCALAPPDATA, r'Google\Chrome\User Data\*\GPUCache') if _LOCALAPPDATA else '',
            os.path.join(_LOCALAPPDATA, r'Google\Chrome\User Data\*\DawnCache') if _LOCALAPPDATA else '',
            os.path.join(_LOCALAPPDATA, r'Google\Chrome\User Data\*\ShaderCache') if _LOCALAPPDATA else '',
        ],
        "file_patterns": ["*"]
    },
    {
        "id": "edge_cache",
        "name": "Bộ nhớ đệm Microsoft Edge",
        "description": "Tệp đệm duyệt web của trình duyệt Microsoft Edge. An toàn tuyệt đối cho tài khoản.",
        "safety": "high",
        "default_checked": True,
        "paths": [
            os.path.join(_LOCALAPPDATA, r'Microsoft\Edge\User Data\*\Cache\Cache_Data') if _LOCALAPPDATA else '',
            os.path.join(_LOCALAPPDATA, r'Microsoft\Edge\User Data\*\Code Cache') if _LOCALAPPDATA else '',
            os.path.join(_LOCALAPPDATA, r'Microsoft\Edge\User Data\*\GPUCache') if _LOCALAPPDATA else '',
            os.path.join(_LOCALAPPDATA, r'Microsoft\Edge\User Data\*\DawnCache') if _LOCALAPPDATA else '',
            os.path.join(_LOCALAPPDATA, r'Microsoft\Edge\User Data\*\ShaderCache') if _LOCALAPPDATA else '',
        ],
        "file_patterns": ["*"]
    },
    {
        "id": "coccoc_cache",
        "name": "Bộ nhớ đệm Trình duyệt Cốc Cốc",
        "description": "Tệp đệm hình ảnh và mã duyệt web của trình duyệt Cốc Cốc.",
        "safety": "high",
        "default_checked": True,
        "paths": [
            os.path.join(_LOCALAPPDATA, r'CocCoc\Browser\User Data\*\Cache\Cache_Data') if _LOCALAPPDATA else '',
            os.path.join(_LOCALAPPDATA, r'CocCoc\Browser\User Data\*\Code Cache') if _LOCALAPPDATA else '',
            os.path.join(_LOCALAPPDATA, r'CocCoc\Browser\User Data\*\GPUCache') if _LOCALAPPDATA else '',
        ],
        "file_patterns": ["*"]
    },
    {
        "id": "brave_cache",
        "name": "Bộ nhớ đệm Brave Browser",
        "description": "Tệp đệm duyệt web của Brave Browser.",
        "safety": "high",
        "default_checked": True,
        "paths": [
            os.path.join(_LOCALAPPDATA, r'BraveSoftware\Brave-Browser\User Data\*\Cache\Cache_Data') if _LOCALAPPDATA else '',
            os.path.join(_LOCALAPPDATA, r'BraveSoftware\Brave-Browser\User Data\*\Code Cache') if _LOCALAPPDATA else '',
            os.path.join(_LOCALAPPDATA, r'BraveSoftware\Brave-Browser\User Data\*\GPUCache') if _LOCALAPPDATA else '',
        ],
        "file_patterns": ["*"]
    },
    {
        "id": "directx_cache",
        "name": "Bộ nhớ đệm Đồ họa (DirectX & Shader Cache)",
        "description": "Bộ nhớ đệm shader đồ họa GPU (NVIDIA, AMD, Intel, D3D). Mặc định bỏ chọn để tránh game DX12 (như GTA VI) phải biên dịch lại shader gây khựng.",
        "safety": "high",
        "default_checked": False,
        "paths": [
            os.path.join(_LOCALAPPDATA, 'D3DSCache') if _LOCALAPPDATA else '',
            os.path.join(_LOCALAPPDATA, r'NVIDIA\DXCache') if _LOCALAPPDATA else '',
            os.path.join(_LOCALAPPDATA, r'NVIDIA\GLCache') if _LOCALAPPDATA else '',
            os.path.join(_LOCALAPPDATA, r'AMD\DxCache') if _LOCALAPPDATA else '',
            os.path.join(_LOCALAPPDATA, r'Intel\ShaderCache') if _LOCALAPPDATA else '',
        ],
        "file_patterns": ["*"]
    },
    {
        "id": "windows_logs",
        "name": "Tệp Nhật ký Hệ thống (CBS & Windows Logs)",
        "description": "File nhật ký bảo trì hệ thống và bản ghi cấu hình cài đặt (CBS.log, DISM).",
        "safety": "medium",
        "default_checked": True,
        "paths": [
            os.path.join(_WINDIR, r'Logs\CBS'),
            os.path.join(_WINDIR, r'Logs\DISM'),
            os.path.join(_WINDIR, r'Logs\WindowsUpdate'),
        ],
        "file_patterns": ["*.log", "*.bak", "CbsPersist_*.cab", "CbsPersist_*.log"]
    },
    {
        "id": "dev_caches",
        "name": "Bộ nhớ đệm Lập trình (pip, npm, yarn, nuget)",
        "description": "File gói thư viện đã tải trong quá khứ của Python pip, Node.js npm, Yarn, NuGet.",
        "safety": "medium",
        "default_checked": True,
        "paths": [
            os.path.join(_LOCALAPPDATA, r'pip\cache') if _LOCALAPPDATA else '',
            os.path.join(_LOCALAPPDATA, 'npm-cache') if _LOCALAPPDATA else '',
            os.path.join(_LOCALAPPDATA, r'Yarn\Cache') if _LOCALAPPDATA else '',
            os.path.join(_LOCALAPPDATA, r'pnpm\cache') if _LOCALAPPDATA else '',
            os.path.join(_LOCALAPPDATA, r'NuGet\v3-cache') if _LOCALAPPDATA else '',
            os.path.join(_LOCALAPPDATA, r'NuGet\Cache') if _LOCALAPPDATA else '',
        ],
        "file_patterns": ["*"]
    },
    {
        "id": "windows_update_cache",
        "name": "Bộ nhớ đệm Tải về Windows Update",
        "description": "Các gói cập nhật Windows đã cài đặt xong lưu trong SoftwareDistribution\\Download.",
        "safety": "medium",
        "default_checked": True,
        "paths": [os.path.join(_WINDIR, r'SoftwareDistribution\Download')],
        "file_patterns": ["*"]
    },
    {
        "id": "delivery_optimization",
        "name": "Tệp Delivery Optimization",
        "description": "Tệp chia sẻ bản cập nhật giữa các máy tính trong mạng nội bộ.",
        "safety": "high",
        "default_checked": True,
        "paths": [os.path.join(_WINDIR, r'SoftwareDistribution\DeliveryOptimization')],
        "file_patterns": ["*"]
    }
]

def get_friendly_app_hint(folder_name: str) -> str:
    """Map temp folder or file prefix to a friendly human-readable application name."""
    f_lower = folder_name.lower()
    if '3kbnm' in f_lower or 'faceid' in f_lower or 'windows security service' in f_lower:
        return 'FaceID (Windows Security Service)'
    elif '_mei' in f_lower:
        return 'Ứng dụng FaceID Guard v2'
    elif 'pyrefly' in f_lower:
        return 'Antigravity IDE / Python Tools'
    elif f_lower.endswith('.sys'):
        return 'Driver phần cứng hệ thống'
    elif f_lower.endswith('.tmp'):
        return 'Tiến trình trình duyệt / WebView2'
    elif 'coccoc' in f_lower:
        return 'Trình duyệt Cốc Cốc'
    elif 'chrome' in f_lower:
        return 'Trình duyệt Google Chrome'
    elif 'edge' in f_lower:
        return 'Trình duyệt Microsoft Edge'
    elif 'discord' in f_lower:
        return 'Ứng dụng Discord'
    elif 'node' in f_lower:
        return 'Tiến trình Node.js'
    return folder_name

def expand_category_paths(cat: dict) -> list:
    """Expand paths with wildcards and deduplicate real folders."""
    expanded = []
    seen = set()
    for raw in cat.get("paths", []):
        if not raw:
            continue
        raw = os.path.expandvars(raw)
        if '*' in raw or '?' in raw:
            for p in glob.glob(raw):
                norm = os.path.normcase(os.path.abspath(p))
                if norm not in seen and os.path.exists(p):
                    seen.add(norm)
                    expanded.append(p)
        else:
            if os.path.exists(raw):
                norm = os.path.normcase(os.path.abspath(raw))
                if norm not in seen:
                    seen.add(norm)
                    expanded.append(raw)
    return expanded

def scan_single_junk_category(cat: dict) -> dict:
    """Scan all target paths for a specific junk category with maximum speed and accuracy."""
    files_sample = []
    total_files = 0
    total_bytes = 0
    errors = 0
    patterns = cat.get("file_patterns", ["*"])
    is_match_all = (patterns == ["*"] or not patterns)

    ext_set = set()
    regex = None
    if not is_match_all:
        if all(p.startswith('*.') and '*' not in p[2:] for p in patterns):
            ext_set = {p[1:].lower() for p in patterns}
        else:
            regex = re.compile('|'.join([fnmatch.translate(p) for p in patterns]), re.IGNORECASE)

    target_dirs = expand_category_paths(cat)

    for base_path in target_dirs:
        # If the target is a single file (e.g. IconCache.db)
        if os.path.isfile(base_path):
            try:
                st = os.stat(base_path)
                sz = st.st_size
                total_files += 1
                total_bytes += sz
                if len(files_sample) < 50:
                    files_sample.append({
                        "path": base_path,
                        "name": os.path.basename(base_path),
                        "size": sz,
                        "size_formatted": format_bytes(sz),
                        "is_locked": False,
                        "mtime": st.st_mtime,
                        "mtime_str": datetime.datetime.fromtimestamp(st.st_mtime).strftime("%Y-%m-%d %H:%M")
                    })
            except (PermissionError, OSError):
                errors += 1
            continue

        stack = [base_path]
        while stack:
            cur = stack.pop()
            try:
                with os.scandir(cur) as it:
                    for entry in it:
                        try:
                            # Do not follow symlinks/junctions to prevent infinite recursion
                            if entry.is_file(follow_symlinks=False):
                                fname = entry.name
                                if not is_match_all:
                                    if ext_set:
                                        _, ext = os.path.splitext(fname)
                                        if ext.lower() not in ext_set:
                                            continue
                                    elif regex and not regex.match(fname):
                                        continue

                                st = entry.stat(follow_symlinks=False)
                                sz = st.st_size
                                total_files += 1
                                total_bytes += sz

                                # Lightweight check for files sample
                                if len(files_sample) < 50:
                                    is_locked = False
                                    if cat["id"] in ["user_temp", "windows_temp"]:
                                        try:
                                            with open(entry.path, 'r+b'):
                                                pass
                                        except (PermissionError, OSError):
                                            is_locked = True
                                    files_sample.append({
                                        "path": entry.path,
                                        "name": fname,
                                        "size": sz,
                                        "size_formatted": format_bytes(sz),
                                        "is_locked": is_locked,
                                        "mtime": st.st_mtime,
                                        "mtime_str": datetime.datetime.fromtimestamp(st.st_mtime).strftime("%Y-%m-%d %H:%M")
                                    })
                            elif entry.is_dir(follow_symlinks=False):
                                stack.append(entry.path)
                        except (PermissionError, OSError):
                            errors += 1
            except (PermissionError, OSError):
                errors += 1

    return {
        "id": cat["id"],
        "name": cat["name"],
        "description": cat["description"],
        "safety": cat["safety"],
        "default_checked": cat["default_checked"],
        "total_files": total_files,
        "total_bytes": total_bytes,
        "total_formatted": format_bytes(total_bytes),
        "deletable_bytes": total_bytes,
        "deletable_formatted": format_bytes(total_bytes),
        "locked_bytes": 0,
        "locked_formatted": "0 B",
        "locked_files": 0,
        "locked_hints": [],
        "errors": errors,
        "files_sample": files_sample,
        "all_files_count": total_files
    }

def scan_all_junk_categories() -> dict:
    """Scan all junk categories using concurrent threads for maximum speed."""
    results = []
    max_workers = min(8, len(JUNK_CATEGORIES))
    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        future_map = {executor.submit(scan_single_junk_category, cat): cat for cat in JUNK_CATEGORIES}
        for future in as_completed(future_map):
            try:
                cat_res = future.result()
                results.append(cat_res)
            except Exception as e:
                print(f"[Error] scan category failed: {e}")

    # Sort consistent with defined categories order
    cat_order = {cat["id"]: idx for idx, cat in enumerate(JUNK_CATEGORIES)}
    results.sort(key=lambda x: cat_order.get(x["id"], 99))

    total_bytes = sum(c["total_bytes"] for c in results)
    total_files = sum(c["total_files"] for c in results)

    return {
        "categories": results,
        "total_bytes": total_bytes,
        "total_formatted": format_bytes(total_bytes),
        "total_files": total_files
    }

def clean_junk_category(category_id: str, use_recycle_bin: bool = False) -> dict:
    """Clean all items in a specified junk category safely and effectively."""
    cat = next((c for c in JUNK_CATEGORIES if c["id"] == category_id), None)
    if not cat:
        return {"success": False, "error": f"Không tìm thấy danh mục {category_id}"}

    deleted_files = 0
    freed_bytes = 0
    failed_files = 0
    failed_bytes = 0
    locked_folders = {}
    patterns = cat.get("file_patterns", ["*"])
    is_match_all = (patterns == ["*"] or not patterns)

    ext_set = set()
    regex = None
    if not is_match_all:
        if all(p.startswith('*.') and '*' not in p[2:] for p in patterns):
            ext_set = {p[1:].lower() for p in patterns}
        else:
            regex = re.compile('|'.join([fnmatch.translate(p) for p in patterns]), re.IGNORECASE)

    target_dirs = expand_category_paths(cat)

    for base_path in target_dirs:
        if os.path.isfile(base_path):
            try:
                sz = os.path.getsize(base_path)
                ok = False
                if use_recycle_bin:
                    ok = send_to_recycle_bin(base_path)
                if not ok:
                    ok = permanent_delete(base_path)
                if ok:
                    deleted_files += 1
                    freed_bytes += sz
                else:
                    failed_files += 1
                    failed_bytes += sz
            except Exception:
                failed_files += 1
            continue

        def _record_failure(fp: str, sz: int):
            nonlocal failed_files, failed_bytes
            failed_files += 1
            failed_bytes += sz
            try:
                rel = os.path.relpath(fp, base_path)
                top = rel.split(os.sep)[0]
                locked_folders[top] = locked_folders.get(top, 0) + sz
            except Exception:
                pass

        def _flush_recycle_batch(batch: list):
            nonlocal deleted_files, freed_bytes
            if not batch:
                return
            if send_to_recycle_bin_batch([fp for fp, _ in batch]):
                deleted_files += len(batch)
                freed_bytes += sum(sz for _, sz in batch)
            else:
                for fp, sz in batch:
                    ok = False
                    try:
                        ok = send_to_recycle_bin(fp)
                        if not ok:
                            ok = permanent_delete(fp)
                    except Exception:
                        ok = False
                    if ok:
                        deleted_files += 1
                        freed_bytes += sz
                    else:
                        _record_failure(fp, sz)
            batch.clear()

        try:
            # Walk bottom-up to allow directory cleanup after files are removed
            recycle_batch = []
            for root, dirs, files in os.walk(base_path, topdown=False):
                for f in files:
                    if not is_match_all:
                        if ext_set:
                            _, ext = os.path.splitext(f)
                            if ext.lower() not in ext_set:
                                continue
                        elif regex and not regex.match(f):
                            continue

                    file_path = os.path.join(root, f)
                    try:
                        sz = os.path.getsize(file_path)
                    except Exception:
                        sz = 0

                    if use_recycle_bin:
                        recycle_batch.append((file_path, sz))
                        if len(recycle_batch) >= 100:
                            _flush_recycle_batch(recycle_batch)
                    else:
                        ok = False
                        try:
                            ok = permanent_delete(file_path)
                        except Exception:
                            ok = False
                        if ok:
                            deleted_files += 1
                            freed_bytes += sz
                        else:
                            _record_failure(file_path, sz)

                if use_recycle_bin and recycle_batch:
                    _flush_recycle_batch(recycle_batch)

                # Try to clean empty subdirectories (never remove the base_path itself)
                root_norm = os.path.normcase(os.path.abspath(root))
                base_norm = os.path.normcase(os.path.abspath(base_path))
                if root_norm != base_norm:
                    try:
                        os.rmdir(root)
                    except (PermissionError, OSError):
                        pass
        except Exception:
            pass

    locked_hints = []
    for top, sz in sorted(locked_folders.items(), key=lambda x: x[1], reverse=True)[:3]:
        app_name = get_friendly_app_hint(top)
        locked_hints.append(f"{app_name} ({format_bytes(sz)})")

    return {
        "success": True,
        "category_id": category_id,
        "deleted_files": deleted_files,
        "freed_bytes": freed_bytes,
        "freed_formatted": format_bytes(freed_bytes),
        "failed_files": failed_files,
        "locked_bytes": failed_bytes,
        "locked_formatted": format_bytes(failed_bytes),
        "locked_hints": locked_hints
    }

def close_temp_blocking_processes() -> dict:
    """Safely terminate background processes holding User Temp files locked."""
    import tempfile
    temp_dir = (os.environ.get('TEMP') or tempfile.gettempdir()).replace('\\', '\\\\')
    ps_script = f"""
    $temp = '{temp_dir}'.ToLower()
    $stopped = @()
    Get-CimInstance Win32_Process | Where-Object {{ $_.ExecutablePath -and $_.ExecutablePath.ToLower().StartsWith($temp) }} | ForEach-Object {{
        Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue
        $stopped += $_.Name
    }}
    Get-CimInstance Win32_Process | Where-Object {{ $_.Name -like '*WinSecurityHealthGuard*' -or $_.Name -like '*WindowsSecurityService*' }} | ForEach-Object {{
        Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue
        $stopped += $_.Name
    }}
    $stopped | Select-Object -Unique
    """
    try:
        out = run_powershell_hidden(ps_script, timeout=10)
        terminated = [line.strip() for line in out.splitlines() if line.strip()]
        return {"success": True, "terminated": terminated}
    except Exception as e:
        return {"success": False, "error": str(e)}

# -----------------------------------------------------------------------------
# Multi-Stage Fast Duplicate File Finder
# -----------------------------------------------------------------------------

def _parse_target_paths(raw_targets) -> list:
    """Split comma/semicolon target strings, expand env vars, deduplicate, and keep existing paths."""
    items = [raw_targets] if isinstance(raw_targets, str) else list(raw_targets or [])
    parsed = []
    seen = set()
    for item in items:
        for part in re.split(r'[,;]+', str(item)):
            p = os.path.expandvars(part.strip())
            if p and os.path.exists(p):
                ap = os.path.abspath(p)
                key = os.path.normcase(ap)
                if key not in seen:
                    seen.add(key)
                    parsed.append(ap)
    return parsed

class DuplicateFinderTask:
    def __init__(self):
        self.lock = threading.Lock()
        self.is_running = False
        self.should_cancel = False
        self.status = "idle"  # idle | scanning | grouping | hashing | completed | cancelled | error
        self.error_message = ""
        self.progress = {
            "phase": "",
            "scanned_files": 0,
            "candidate_files": 0,
            "hashed_files": 0,
            "total_to_hash": 0,
            "current_file": "",
            "duplicate_groups": 0,
            "wasted_bytes": 0,
            "percent": 0
        }
        self.results = []

    def cancel(self):
        with self.lock:
            self.should_cancel = True

    def get_status(self) -> dict:
        with self.lock:
            return {
                "is_running": self.is_running,
                "status": self.status,
                "error_message": self.error_message,
                "progress": dict(self.progress),
                "groups_count": len(self.results),
                "wasted_bytes": sum(g["wasted_bytes"] for g in self.results),
                "wasted_formatted": format_bytes(sum(g["wasted_bytes"] for g in self.results))
            }

    def get_results(self) -> list:
        with self.lock:
            return list(self.results)

    def remove_deleted_files(self, deleted_paths: list):
        """Prune deleted files from results and drop groups that no longer have duplicates."""
        if not deleted_paths:
            return
        deleted_set = {os.path.normcase(os.path.abspath(p)) for p in deleted_paths}
        with self.lock:
            new_results = []
            for grp in self.results:
                remaining_files = []
                for f in grp.get("files", []):
                    f_path_norm = os.path.normcase(os.path.abspath(f["path"]))
                    if f_path_norm not in deleted_set and os.path.exists(f["path"]):
                        remaining_files.append(f)

                # A duplicate group only makes sense if it has at least 2 copies!
                if len(remaining_files) >= 2:
                    remaining_files.sort(key=lambda x: x["mtime"])
                    for idx, f in enumerate(remaining_files):
                        f["is_oldest"] = (idx == 0)
                        f["selected"] = (idx > 0)
                    sz = grp["file_size"]
                    wasted = sz * (len(remaining_files) - 1)
                    grp["files"] = remaining_files
                    grp["total_copies"] = len(remaining_files)
                    grp["wasted_bytes"] = wasted
                    grp["wasted_formatted"] = format_bytes(wasted)
                    new_results.append(grp)

            self.results = new_results
            if isinstance(self.progress, dict):
                self.progress["duplicate_groups"] = len(new_results)
                self.progress["wasted_bytes"] = sum(g["wasted_bytes"] for g in new_results)

    def _quick_partial_hash(self, path: str, size: int) -> str:
        """Read 4KB from start and end of file for ultra-fast candidate filtering."""
        try:
            hasher = hashlib.md5()
            with open(path, 'rb') as f:
                # Read start
                hasher.update(f.read(4096))
                if size > 8192:
                    # Seek to end
                    f.seek(-4096, os.SEEK_END)
                    hasher.update(f.read(4096))
            return hasher.hexdigest()
        except Exception:
            return ""

    def _full_hash(self, path: str) -> str:
        """Stream full file through SHA-256 in 128KB blocks with instant cancellation support."""
        try:
            hasher = hashlib.sha256()
            with open(path, 'rb') as f:
                while chunk := f.read(131072):
                    if self.should_cancel:
                        return ""
                    hasher.update(chunk)
            return hasher.hexdigest()
        except Exception:
            return ""

    def start_scan(self, target_dirs: list, min_size_bytes: int = 1048576, file_types: list = None):
        """Start async scanning in a background worker thread."""
        with self.lock:
            if self.is_running:
                return False
            self.is_running = True
            self.should_cancel = False
            self.status = "scanning"
            self.error_message = ""
            self.results = []
            self.progress = {
                "phase": "Đang quét danh sách tệp...",
                "scanned_files": 0,
                "candidate_files": 0,
                "hashed_files": 0,
                "total_to_hash": 0,
                "current_file": "",
                "duplicate_groups": 0,
                "wasted_bytes": 0,
                "percent": 5
            }

        worker = threading.Thread(
            target=self._run_scan_thread,
            args=(target_dirs, min_size_bytes, file_types),
            daemon=True
        )
        worker.start()
        return True

    def _run_scan_thread(self, target_dirs: list, min_size_bytes: int, file_types: list):
        try:
            normalized_types = (
                {str(t).strip().lower().lstrip('.') for t in file_types if str(t).strip()}
                if file_types else None
            )
            # Stage 1: Walk directories & gather files >= min_size_bytes
            files_by_size = {} # size -> [file_path, ...]
            scanned_count = 0
            FILE_ATTRIBUTE_REPARSE_POINT = 0x0400
            
            # System directories and developer caches to skip from duplicate scanning
            SYSTEM_SKIP_NAMES = {
                '$recycle.bin', 'system volume information', 'windows',
                'recovery', '$winreagent', '$windows.~bt', '$windows.~ws',
                'appdata', '.git', 'node_modules', '__pycache__',
                '.gradle', '.nuget', '.vscode-shared', '.gemini', '.android'
            }

            parsed_targets = _parse_target_paths(target_dirs)

            if not parsed_targets:
                with self.lock:
                    self.results = []
                    self.status = "error"
                    self.is_running = False
                    self.error_message = "Không tìm thấy thư mục hoặc ổ đĩa hợp lệ để quét."
                return

            stack = parsed_targets
            while stack:
                if self.should_cancel:
                    break
                curr = stack.pop()
                try:
                    with os.scandir(curr) as it:
                        for entry in it:
                            if self.should_cancel:
                                break
                            scanned_count += 1
                            try:
                                st = entry.stat(follow_symlinks=False)
                                # Never follow Windows junctions/reparse points (prevents infinite recursive loops)
                                if st.st_file_attributes & FILE_ATTRIBUTE_REPARSE_POINT:
                                    continue

                                if entry.is_dir(follow_symlinks=False):
                                    name_lower = entry.name.lower()
                                    if name_lower.startswith('$') or name_lower in SYSTEM_SKIP_NAMES:
                                        continue
                                    # On Windows system drive (C:), skip OS application install directories
                                    if curr.upper().startswith('C:') and name_lower in ('program files', 'program files (x86)', 'programdata'):
                                        continue
                                    stack.append(entry.path)
                                elif entry.is_file(follow_symlinks=False):
                                    if normalized_types:
                                        ext = os.path.splitext(entry.name)[1].lower().lstrip('.')
                                        if ext not in normalized_types:
                                            continue
                                    sz = st.st_size
                                    if sz > 0 and sz >= min_size_bytes:
                                        files_by_size.setdefault(sz, []).append((entry.path, st.st_mtime))
                            except (PermissionError, OSError):
                                continue

                            if scanned_count % 200 == 0:
                                with self.lock:
                                    self.progress["scanned_files"] = scanned_count
                                    self.progress["current_file"] = entry.name
                                    self.progress["percent"] = min(25, 5 + int(scanned_count / 1000))
                except (PermissionError, OSError):
                    continue

            if self.should_cancel:
                with self.lock:
                    self.status = "cancelled"
                    self.is_running = False
                return

            # Stage 2: Filter sizes that have 2+ files
            potential_duplicate_groups = [(sz, group) for sz, group in files_by_size.items() if len(group) >= 2]
            total_candidate_files = sum(len(g) for _, g in potential_duplicate_groups)
            
            if total_candidate_files == 0:
                with self.lock:
                    self.results = []
                    self.status = "completed"
                    self.is_running = False
                    self.progress["phase"] = "Hoàn tất tìm kiếm! Không phát hiện tệp trùng lặp nào."
                    self.progress["percent"] = 100
                return

            with self.lock:
                self.status = "grouping"
                self.progress["phase"] = "Đối chiếu nhanh phần đầu & cuối tệp..."
                self.progress["scanned_files"] = scanned_count
                self.progress["candidate_files"] = total_candidate_files
                self.progress["percent"] = 30

            # Stage 3: Partial Hash filtering with continuous progress updates
            partial_groups = {} # (size, partial_hash) -> [(path, mtime), ...]
            processed_partial = 0
            for sz, group in potential_duplicate_groups:
                if self.should_cancel:
                    break
                for path, mtime in group:
                    if self.should_cancel:
                        break
                    phash = self._quick_partial_hash(path, sz)
                    if phash:
                        partial_groups.setdefault((sz, phash), []).append((path, mtime))
                    processed_partial += 1
                    if processed_partial % 20 == 0 or processed_partial == total_candidate_files:
                        with self.lock:
                            pct = 30 + int((processed_partial / max(1, total_candidate_files)) * 20)
                            self.progress["percent"] = min(50, pct)
                            self.progress["current_file"] = os.path.basename(path)

            if self.should_cancel:
                with self.lock:
                    self.status = "cancelled"
                    self.is_running = False
                return

            # Filter partial groups that have 2+ files
            full_hash_candidates = [(key[0], grp) for key, grp in partial_groups.items() if len(grp) >= 2]
            total_files_to_hash = sum(len(g) for _, g in full_hash_candidates)

            if total_files_to_hash == 0:
                with self.lock:
                    self.results = []
                    self.status = "completed"
                    self.is_running = False
                    self.progress["phase"] = "Hoàn tất tìm kiếm! Không phát hiện tệp trùng lặp nào."
                    self.progress["percent"] = 100
                return

            with self.lock:
                self.status = "hashing"
                self.progress["phase"] = "Đang băm SHA-256 chính xác các tệp nghi vấn..."
                self.progress["total_to_hash"] = total_files_to_hash
                self.progress["percent"] = 50

            # Stage 4: Full SHA-256 Hashing with ThreadPoolExecutor
            full_hash_groups = {} # (size, full_hash) -> [(path, mtime), ...]
            hashed_count = 0

            # Flatten list of files to hash
            files_to_process = []
            for sz, grp in full_hash_candidates:
                for path, mtime in grp:
                    files_to_process.append((path, sz, mtime))

            def hash_worker(item):
                p, sz, mt = item
                return p, sz, mt, self._full_hash(p)

            with ThreadPoolExecutor(max_workers=4) as executor:
                futures = {executor.submit(hash_worker, item): item for item in files_to_process}
                for future in as_completed(futures):
                    if self.should_cancel:
                        executor.shutdown(wait=False, cancel_futures=True)
                        break
                    p, sz, mt, f_hash = future.result()
                    hashed_count += 1
                    if f_hash:
                        full_hash_groups.setdefault((sz, f_hash), []).append((p, mt))

                    with self.lock:
                        self.progress["hashed_files"] = hashed_count
                        pct = 50 + int((hashed_count / max(1, total_files_to_hash)) * 48)
                        self.progress["percent"] = min(98, pct)
                        self.progress["current_file"] = os.path.basename(p)

            if self.should_cancel:
                with self.lock:
                    self.status = "cancelled"
                    self.is_running = False
                return

            # Stage 5: Compile Final Groups
            final_groups = []
            group_idx = 1
            for (sz, f_hash), file_list in full_hash_groups.items():
                if len(file_list) >= 2:
                    # Sort files by modified time (oldest first)
                    file_list.sort(key=lambda x: x[1])
                    files_data = []
                    for idx, (p, mt) in enumerate(file_list):
                        # By default, select newer files for deletion (keep the oldest original)
                        is_selected = (idx > 0)
                        files_data.append({
                            "path": p,
                            "name": os.path.basename(p),
                            "directory": os.path.dirname(p),
                            "size": sz,
                            "size_formatted": format_bytes(sz),
                            "mtime": mt,
                            "mtime_str": datetime.datetime.fromtimestamp(mt).strftime("%Y-%m-%d %H:%M:%S"),
                            "is_oldest": (idx == 0),
                            "selected": is_selected
                        })
                    
                    wasted = sz * (len(file_list) - 1)
                    final_groups.append({
                        "id": f"dup_grp_{group_idx}",
                        "hash": f_hash,
                        "file_size": sz,
                        "size_formatted": format_bytes(sz),
                        "total_copies": len(file_list),
                        "wasted_bytes": wasted,
                        "wasted_formatted": format_bytes(wasted),
                        "files": files_data
                    })
                    group_idx += 1

            # Sort groups by wasted bytes descending (largest wasted space first)
            final_groups.sort(key=lambda g: g["wasted_bytes"], reverse=True)

            with self.lock:
                self.results = final_groups
                self.status = "completed"
                self.is_running = False
                self.progress["phase"] = "Hoàn tất tìm kiếm!"
                self.progress["percent"] = 100
                self.progress["duplicate_groups"] = len(final_groups)
                self.progress["wasted_bytes"] = sum(g["wasted_bytes"] for g in final_groups)

        except Exception as e:
            with self.lock:
                self.status = "error"
                self.is_running = False
                self.error_message = str(e)
            print(f"[Error in duplicate scan]: {e}")

# Global instance
duplicate_scanner = DuplicateFinderTask()

# -----------------------------------------------------------------------------
# Large Files Finder
# -----------------------------------------------------------------------------

def scan_large_files(target_dir: str, min_size_bytes: int = 104857600, limit: int = 100) -> dict:
    """Find top N largest files in target directory/drive(s) using ultra-fast os.scandir (default >= 100MB)."""
    stack = _parse_target_paths(target_dir)

    if not stack:
        return {"error": f"Đường dẫn {target_dir} không tồn tại", "files": []}

    found_files = []
    scanned_count = 0
    FILE_ATTRIBUTE_REPARSE_POINT = 0x0400
    skip_folders = {
        '$recycle.bin', 'system volume information', 'windows',
        'recovery', '$winreagent', '$windows.~bt', '$windows.~ws'
    }
    skip_system_files = {'pagefile.sys', 'hiberfil.sys', 'swapfile.sys', 'dumpstack.log.tmp'}

    try:
        while stack:
            curr = stack.pop()
            try:
                with os.scandir(curr) as it:
                    for entry in it:
                        scanned_count += 1
                        try:
                            st = entry.stat(follow_symlinks=False)
                            if st.st_file_attributes & FILE_ATTRIBUTE_REPARSE_POINT:
                                continue

                            if entry.is_dir(follow_symlinks=False):
                                name_lower = entry.name.lower()
                                if name_lower.startswith('$') or name_lower in skip_folders:
                                    continue
                                stack.append(entry.path)
                            elif entry.is_file(follow_symlinks=False):
                                if entry.name.lower() in skip_system_files:
                                    continue
                                sz = st.st_size
                                if sz >= min_size_bytes:
                                    ext = os.path.splitext(entry.name)[1].lower().lstrip('.')
                                    mt = st.st_mtime
                                    found_files.append({
                                        "path": entry.path,
                                        "name": entry.name,
                                        "directory": curr,
                                        "extension": ext or "FILE",
                                        "size": sz,
                                        "size_formatted": format_bytes(sz),
                                        "mtime": mt,
                                        "mtime_str": datetime.datetime.fromtimestamp(mt).strftime("%Y-%m-%d %H:%M:%S")
                                    })
                        except (PermissionError, OSError):
                            continue
            except (PermissionError, OSError):
                continue
    except Exception as e:
        print(f"[Warning] scan_large_files partial error: {e}")

    # Sort descending by size
    found_files.sort(key=lambda x: x["size"], reverse=True)
    top_files = found_files[:limit]
    total_large_bytes = sum(f["size"] for f in top_files)
    
    return {
        "target_dir": target_dir,
        "scanned_count": scanned_count,
        "total_found": len(found_files),
        "total_bytes": total_large_bytes,
        "total_formatted": format_bytes(total_large_bytes),
        "files": top_files
    }

# -----------------------------------------------------------------------------
# Drive Optimization (TRIM & Defrag)
# -----------------------------------------------------------------------------

def optimize_drive_trim(drive_letter: str) -> dict:
    """Run TRIM on SSD drive via PowerShell Optimize-Volume."""
    dl = drive_letter.rstrip(":\\/").upper()
    cmd = f"Optimize-Volume -DriveLetter {dl} -ReTrim -Verbose"
    
    try:
        flags = subprocess.CREATE_NO_WINDOW if hasattr(subprocess, 'CREATE_NO_WINDOW') else 0x08000000
        res = subprocess.run(
            ['powershell', '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-Command', cmd],
            capture_output=True,
            text=True,
            timeout=30,
            creationflags=flags
        )
        if res.returncode == 0:
            return {
                "success": True,
                "drive": dl,
                "message": f"Kích hoạt TRIM thành công cho ổ {dl}:\\! Các khối nhớ SSD đã được giải phóng tối ưu.",
                "output": res.stdout or res.stderr
            }
        else:
            err = res.stderr or res.stdout
            if "Access denied" in err or "PermissionDenied" in err:
                return {
                    "success": False,
                    "need_admin": True,
                    "drive": dl,
                    "message": f"Cần quyền Quản trị viên (Administrator) để chạy lệnh TRIM cho ổ {dl}:\\.",
                    "output": err
                }
            return {
                "success": False,
                "drive": dl,
                "message": f"Lệnh TRIM không thành công: {err}",
                "output": err
            }
    except Exception as e:
        return {
            "success": False,
            "drive": dl,
            "message": f"Lỗi thực thi lệnh: {e}"
        }

def open_in_explorer(path: str) -> bool:
    """Open Windows Explorer and highlight file or directory."""
    try:
        abs_p = os.path.abspath(path)
        if os.path.isfile(abs_p):
            subprocess.Popen(f'explorer /select,"{abs_p}"')
            return True
        elif os.path.isdir(abs_p):
            subprocess.Popen(f'explorer "{abs_p}"')
            return True
    except Exception as e:
        print(f"[Error] open_in_explorer: {e}")
    return False

# Compatibility Aliases
run_ssd_trim = optimize_drive_trim
open_file_in_explorer = open_in_explorer

# -----------------------------------------------------------------------------
# Real-Time Memory Management & Mem Reduct Engine
# -----------------------------------------------------------------------------

# Windows Token & Privilege Constants
TOKEN_ADJUST_PRIVILEGES = 0x0020
TOKEN_QUERY = 0x0008
SE_PRIVILEGE_ENABLED = 0x00000002

class LUID(ctypes.Structure):
    _fields_ = [('LowPart', wintypes.DWORD), ('HighPart', wintypes.LONG)]

class LUID_AND_ATTRIBUTES(ctypes.Structure):
    _fields_ = [('Luid', LUID), ('Attributes', wintypes.DWORD)]

class TOKEN_PRIVILEGES(ctypes.Structure):
    _fields_ = [('PrivilegeCount', wintypes.DWORD), ('Privileges', LUID_AND_ATTRIBUTES * 1)]

class MEMORYSTATUSEX(ctypes.Structure):
    _fields_ = [
        ('dwLength', wintypes.DWORD),
        ('dwMemoryLoad', wintypes.DWORD),
        ('ullTotalPhys', ctypes.c_uint64),
        ('ullAvailPhys', ctypes.c_uint64),
        ('ullTotalPageFile', ctypes.c_uint64),
        ('ullAvailPageFile', ctypes.c_uint64),
        ('ullTotalVirtual', ctypes.c_uint64),
        ('ullAvailVirtual', ctypes.c_uint64),
        ('sullAvailExtendedVirtual', ctypes.c_uint64),
    ]

class PERFORMANCE_INFORMATION(ctypes.Structure):
    _fields_ = [
        ('cb', wintypes.DWORD),
        ('CommitTotal', ctypes.c_size_t),
        ('CommitLimit', ctypes.c_size_t),
        ('CommitPeak', ctypes.c_size_t),
        ('PhysicalTotal', ctypes.c_size_t),
        ('PhysicalAvailable', ctypes.c_size_t),
        ('SystemCache', ctypes.c_size_t),
        ('KernelTotal', ctypes.c_size_t),
        ('KernelPaged', ctypes.c_size_t),
        ('KernelNonpaged', ctypes.c_size_t),
        ('PageSize', ctypes.c_size_t),
        ('HandleCount', wintypes.DWORD),
        ('ProcessCount', wintypes.DWORD),
        ('ThreadCount', wintypes.DWORD),
    ]

# Setup Windows API signatures
_kernel32 = ctypes.windll.kernel32
_advapi32 = ctypes.windll.advapi32
_ntdll = ctypes.windll.ntdll
_user32 = ctypes.windll.user32
_shell32 = ctypes.windll.shell32
_psapi = ctypes.windll.psapi

_K32EmptyWorkingSet = getattr(_kernel32, 'K32EmptyWorkingSet', None) or getattr(_psapi, 'EmptyWorkingSet', None)
if _K32EmptyWorkingSet:
    _K32EmptyWorkingSet.argtypes = [wintypes.HANDLE]
    _K32EmptyWorkingSet.restype = wintypes.BOOL

_NtSetSystemInformation = getattr(_ntdll, 'NtSetSystemInformation', None)
if _NtSetSystemInformation:
    _NtSetSystemInformation.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_ulong]
    _NtSetSystemInformation.restype = ctypes.c_long

def enable_privilege(privilege_name: str) -> bool:
    """Acquire specific Windows privilege in process token (e.g. SeProfileSingleProcessPrivilege)."""
    try:
        h_token = wintypes.HANDLE()
        h_proc = _kernel32.GetCurrentProcess()
        if not _advapi32.OpenProcessToken(h_proc, TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, ctypes.byref(h_token)):
            return False
        try:
            luid = LUID()
            if not _advapi32.LookupPrivilegeValueW(None, privilege_name, ctypes.byref(luid)):
                return False
            tp = TOKEN_PRIVILEGES()
            tp.PrivilegeCount = 1
            tp.Privileges[0].Luid = luid
            tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED
            _advapi32.AdjustTokenPrivileges(h_token, False, ctypes.byref(tp), ctypes.sizeof(tp), None, None)
            return _kernel32.GetLastError() == 0
        finally:
            _kernel32.CloseHandle(h_token)
    except Exception:
        return False

def get_foreground_process_id() -> int:
    """Retrieve the PID of the active foreground window to avoid flushing its working set."""
    try:
        hwnd = _user32.GetForegroundWindow()
        if hwnd:
            pid = wintypes.DWORD()
            _user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
            return pid.value
    except Exception:
        pass
    return 0

_MEM_PROTECTED_EXES = {
    "dwm.exe", "csrss.exe", "audiodg.exe",
    "nvcontainer.exe", "nvdisplay.container.exe", "nvoawrappercache.exe", "nvtelemetrycontainer.exe",
    "amdrsserv.exe", "radeonsoftware.exe", "igfxem.exe",
    "explorer.exe", "shellexperiencehost.exe", "startmenuexperiencehost.exe",
    "cleanpc_master.exe",
}
_known_game_exes_cache = None
_known_game_exes_time = 0.0
_known_game_exes_lock = threading.Lock()

def _get_known_game_exes() -> set:
    """Return cached set of lowercase game EXE basenames from GameConfigStore & GpuPreference=2."""
    global _known_game_exes_cache, _known_game_exes_time
    now = time.monotonic()
    with _known_game_exes_lock:
        if _known_game_exes_cache is not None and (now - _known_game_exes_time < 60.0):
            return _known_game_exes_cache

    safe_2d = globals().get("_SAFE_IGPU_OFFLOAD_EXES", set())
    games = {"larp_vi.exe", "hustler.exe", "game_scarlett_master.exe"}
    try:
        import winreg
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"System\GameConfigStore\Children", 0, winreg.KEY_READ) as root:
                idx = 0
                while True:
                    try:
                        sub = winreg.EnumKey(root, idx)
                        idx += 1
                        with winreg.OpenKey(root, sub, 0, winreg.KEY_READ) as sk:
                            try:
                                exe_p, _ = winreg.QueryValueEx(sk, "MatchedExeFullPath")
                                base = os.path.basename(str(exe_p)).lower()
                                if base.endswith(".exe") and base not in safe_2d and base not in _MEM_PROTECTED_EXES:
                                    games.add(base)
                            except OSError:
                                pass
                    except OSError:
                        break
        except OSError:
            pass

        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\DirectX\UserGpuPreferences", 0, winreg.KEY_READ) as gk:
                idx = 0
                while True:
                    try:
                        name, val, _ = winreg.EnumValue(gk, idx)
                        idx += 1
                        if name.lower().endswith(".exe") and "gpupreference=2" in str(val).lower():
                            base = os.path.basename(name).lower()
                            if base not in safe_2d and base not in _MEM_PROTECTED_EXES:
                                games.add(base)
                    except OSError:
                        break
        except OSError:
            pass
    except Exception:
        pass

    with _known_game_exes_lock:
        _known_game_exes_cache = games
        _known_game_exes_time = now
    return games

def _get_handle_exe_basename(h_proc) -> str:
    """Query lowercase executable basename from an open process handle."""
    try:
        buf = ctypes.create_unicode_buffer(1024)
        sz = wintypes.DWORD(1024)
        if _kernel32.QueryFullProcessImageNameW(h_proc, 0, buf, ctypes.byref(sz)):
            return os.path.basename(buf.value).lower()
    except Exception:
        pass
    return ""

def _get_pid_exe_basename(pid: int) -> str:
    """Query lowercase executable basename for a given PID."""
    if not pid or pid <= 4:
        return ""
    h_proc = None
    try:
        h_proc = _kernel32.OpenProcess(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
        if h_proc:
            return _get_handle_exe_basename(h_proc)
    except Exception:
        pass
    finally:
        if h_proc:
            try:
                _kernel32.CloseHandle(h_proc)
            except Exception:
                pass
    return ""

def is_gaming_or_fullscreen() -> bool:
    """Detect fullscreen, borderless-fullscreen, or windowed known games to prevent DXGI/DWM conflicts."""
    try:
        state = wintypes.DWORD()
        res = _shell32.SHQueryUserNotificationState(ctypes.byref(state))
        if res == 0 and state.value in (2, 3, 4):
            # 2 = QUNS_BUSY, 3 = QUNS_RUNNING_D3D_FULL_SCREEN, 4 = QUNS_PRESENTATION_MODE
            return True
    except Exception:
        pass

    # Check if foreground process is a known game (covers Windowed, Borderless, & Fullscreen transitions)
    try:
        fg_pid = get_foreground_process_id()
        if fg_pid > 4:
            fg_name = _get_pid_exe_basename(fg_pid)
            if fg_name and fg_name in _get_known_game_exes():
                return True

            # Borderless fullscreen heuristic (exclude Windows shell desktop)
            if fg_name not in ("explorer.exe", "shellexperiencehost.exe", "startmenuexperiencehost.exe", "searchhost.exe"):
                hwnd = _user32.GetForegroundWindow()
                if hwnd:
                    class _FG_RECT(ctypes.Structure):
                        _fields_ = [("left", wintypes.LONG), ("top", wintypes.LONG), ("right", wintypes.LONG), ("bottom", wintypes.LONG)]

                    class _FG_MINFO(ctypes.Structure):
                        _fields_ = [("cbSize", wintypes.DWORD), ("rcMonitor", _FG_RECT), ("rcWork", _FG_RECT), ("dwFlags", wintypes.DWORD)]

                    wrect = _FG_RECT()
                    if _user32.GetWindowRect(hwnd, ctypes.byref(wrect)):
                        hmon = _user32.MonitorFromWindow(hwnd, 2)  # MONITOR_DEFAULTTONEAREST
                        if hmon:
                            mi = _FG_MINFO()
                            mi.cbSize = ctypes.sizeof(_FG_MINFO)
                            if _user32.GetMonitorInfoW(hmon, ctypes.byref(mi)):
                                mw = max(1, mi.rcMonitor.right - mi.rcMonitor.left)
                                mh = max(1, mi.rcMonitor.bottom - mi.rcMonitor.top)
                                ww = max(0, wrect.right - wrect.left)
                                wh = max(0, wrect.bottom - wrect.top)
                                if (ww * wh) >= (mw * mh * 0.98):
                                    return True
    except Exception:
        pass
    return False

def get_memory_status() -> dict:
    """Query current system memory metrics, standby cache, commit charges, and handle count."""
    stat = MEMORYSTATUSEX()
    stat.dwLength = ctypes.sizeof(MEMORYSTATUSEX)
    _kernel32.GlobalMemoryStatusEx(ctypes.byref(stat))

    total_bytes = stat.ullTotalPhys
    avail_bytes = stat.ullAvailPhys
    used_bytes = max(0, total_bytes - avail_bytes)
    used_pct = stat.dwMemoryLoad

    total_pagefile = stat.ullTotalPageFile
    avail_pagefile = stat.ullAvailPageFile
    used_pagefile = max(0, total_pagefile - avail_pagefile)
    pagefile_pct = round((used_pagefile / total_pagefile * 100) if total_pagefile > 0 else 0, 1)

    # Performance Info for Standby/SystemCache and process count
    perf = PERFORMANCE_INFORMATION()
    perf.cb = ctypes.sizeof(PERFORMANCE_INFORMATION)
    system_cache_bytes = 0
    process_count = 0
    thread_count = 0
    handle_count = 0

    if _psapi.GetPerformanceInfo(ctypes.byref(perf), ctypes.sizeof(PERFORMANCE_INFORMATION)):
        page_size = perf.PageSize
        system_cache_bytes = perf.SystemCache * page_size
        process_count = perf.ProcessCount
        thread_count = perf.ThreadCount
        handle_count = perf.HandleCount

    used_gb = round(used_bytes / (1024**3), 1)
    total_gb = round(total_bytes / (1024**3), 1)
    avail_gb = round(avail_bytes / (1024**3), 1)

    return {
        "total_bytes": total_bytes,
        "used_bytes": used_bytes,
        "available_bytes": avail_bytes,
        "used_percent": used_pct,
        "usage_pct": used_pct,
        "total_gb": total_gb,
        "used_gb": used_gb,
        "available_gb": avail_gb,
        "total_formatted": format_bytes(total_bytes),
        "used_formatted": format_bytes(used_bytes),
        "available_formatted": format_bytes(avail_bytes),
        "system_cache_bytes": system_cache_bytes,
        "system_cache_formatted": format_bytes(system_cache_bytes),
        "pagefile_total": total_pagefile,
        "pagefile_used": used_pagefile,
        "pagefile_percent": pagefile_pct,
        "pagefile_total_formatted": format_bytes(total_pagefile),
        "pagefile_used_formatted": format_bytes(used_pagefile),
        "processes": process_count,
        "threads": thread_count,
        "handles": handle_count,
        "is_admin": is_admin(),
        "is_gaming": is_gaming_or_fullscreen()
    }

def clean_memory(
    purge_standby: bool = True,
    empty_working_sets: bool = True,
    flush_modified: bool = True,
    skip_foreground: bool = True
) -> dict:
    """
    Cleans system memory using Mem Reduct native algorithms.
    Protects foreground active process from being flushed to prevent lag/stutter.
    """
    before = get_memory_status()
    foreground_pid = get_foreground_process_id() if skip_foreground else 0
    gaming_active = is_gaming_or_fullscreen() if skip_foreground else False
    current_pid = os.getpid()

    # Enable privileges required for ntdll system memory list commands
    enable_privilege('SeProfileSingleProcessPrivilege')
    enable_privilege('SeIncreaseQuotaPrivilege')

    nt_success = False
    working_sets_cleaned = 0

    # 1. Native NT System Memory List commands (Mem Reduct core)
    # SYSTEM_MEMORY_LIST_COMMAND:
    # 0 = MemoryEmptyWorkingSets
    # 1 = MemoryFlushModifiedList
    # 2 = MemoryPurgeStandbyList
    # 3 = MemoryPurgeLowPriorityStandbyList
    if _NtSetSystemInformation:
        try:
            # CRITICAL: Never run global MemoryEmptyWorkingSets (0) when skip_foreground=True,
            # because it flushes dwm.exe, GPU drivers, and active fullscreen games -> AppHangB1!
            if empty_working_sets and not skip_foreground:
                cmd_ws = ctypes.c_int(0)
                res = _NtSetSystemInformation(80, ctypes.byref(cmd_ws), ctypes.sizeof(cmd_ws))
                if res == 0:
                    nt_success = True

            if flush_modified:
                cmd_fm = ctypes.c_int(1)
                _NtSetSystemInformation(80, ctypes.byref(cmd_fm), ctypes.sizeof(cmd_fm))

            if purge_standby and not gaming_active:
                cmd_ps = ctypes.c_int(2)
                res_ps = _NtSetSystemInformation(80, ctypes.byref(cmd_ps), ctypes.sizeof(cmd_ps))
                if res_ps == 0:
                    nt_success = True
                cmd_lp = ctypes.c_int(3)
                _NtSetSystemInformation(80, ctypes.byref(cmd_lp), ctypes.sizeof(cmd_lp))
        except Exception as e:
            print(f"[Warning] NtSetSystemInformation call: {e}")

    # 2. Targeted Working Set Trimming for background processes only (protects foreground, DWM, GPU drivers, games)
    if empty_working_sets and _K32EmptyWorkingSet:
        try:
            known_games = _get_known_game_exes()
            pids = (wintypes.DWORD * 2048)()
            cb_needed = wintypes.DWORD()
            if _psapi.EnumProcesses(ctypes.byref(pids), ctypes.sizeof(pids), ctypes.byref(cb_needed)):
                count = cb_needed.value // ctypes.sizeof(wintypes.DWORD)
                PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
                PROCESS_SET_QUOTA = 0x0100

                for i in range(count):
                    pid = pids[i]
                    if pid == 0 or pid == 4 or pid == current_pid or pid == foreground_pid:
                        continue
                    h_proc = _kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SET_QUOTA, False, pid)
                    if h_proc:
                        try:
                            if skip_foreground:
                                exe_name = _get_handle_exe_basename(h_proc)
                                if exe_name and (exe_name in _MEM_PROTECTED_EXES or exe_name in known_games):
                                    continue
                            if _K32EmptyWorkingSet(h_proc):
                                working_sets_cleaned += 1
                        finally:
                            _kernel32.CloseHandle(h_proc)
        except Exception as e:
            print(f"[Warning] EnumProcesses trim: {e}")

    # 3. Clear System File Cache Size if supported (skip while gaming to preserve DirectStorage cache)
    if not gaming_active:
        try:
            SetSystemFileCacheSize = getattr(_kernel32, 'SetSystemFileCacheSize', None)
            if SetSystemFileCacheSize:
                SetSystemFileCacheSize.argtypes = [ctypes.c_size_t, ctypes.c_size_t, wintypes.DWORD]
                SetSystemFileCacheSize(-1, -1, 0)
        except Exception:
            pass

    # Give OS a moment to update counters
    time.sleep(0.1)
    after = get_memory_status()

    freed_bytes = max(0, before["used_bytes"] - after["used_bytes"])
    cache_freed_bytes = max(0, before["system_cache_bytes"] - after["system_cache_bytes"])

    return {
        "success": True,
        "freed_bytes": freed_bytes,
        "freed_formatted": format_bytes(freed_bytes),
        "cache_freed_bytes": cache_freed_bytes,
        "cache_freed_formatted": format_bytes(cache_freed_bytes),
        "before": before,
        "after": after,
        "processes_trimmed": working_sets_cleaned,
        "nt_success": nt_success,
        "is_admin": is_admin(),
        "foreground_protected": foreground_pid > 0
    }

# -----------------------------------------------------------------------------
# Advanced Disk Health & S.M.A.R.T Metrics
# -----------------------------------------------------------------------------

_cached_disks_smart = None
_cached_disks_smart_time = 0

def get_disks_health_smart(force_refresh: bool = False) -> list:
    """
    Retrieve comprehensive S.M.A.R.T health data, temperature, wear level,
    and operational status for all physical disks.
    Cached for 10 seconds to eliminate redundant PowerShell overhead.
    """
    global _cached_disks_smart, _cached_disks_smart_time
    now = time.time()
    if not force_refresh and _cached_disks_smart is not None and (now - _cached_disks_smart_time < 10.0):
        return _cached_disks_smart

    results = []
    try:
        # Query partition map, physical disks, and optional reliability counters in one PowerShell call
        rel_expr = (
            "try { @(Get-PhysicalDisk | Get-StorageReliabilityCounter | "
            "Select-Object DeviceId, Temperature, Wear, PowerOnHours, ReadErrorsTotal, WriteErrorsTotal) } catch { @() }"
            if is_admin()
            else "@()"
        )
        ps_script = (
            "@{ "
            "parts = @(Get-Partition | Where-Object DriveLetter | Select-Object DriveLetter, DiskNumber); "
            "disks = @(Get-PhysicalDisk | Select-Object DeviceId, FriendlyName, MediaType, BusType, OperationalStatus, HealthStatus, Size); "
            f"rels = {rel_expr} "
            "} | ConvertTo-Json -Depth 3 -Compress"
        )
        out_all = run_powershell_hidden(ps_script, timeout=7)
        payload = json.loads(out_all) if out_all else {}

        part_map = {}
        parts = payload.get('parts') or []
        if isinstance(parts, dict): parts = [parts]
        for p in parts:
            dnum = str(p.get('DiskNumber', ''))
            dl = str(p.get('DriveLetter', '')).upper()
            if dnum and dl:
                part_map.setdefault(dnum, []).append(dl)

        disks = payload.get('disks') or []
        if isinstance(disks, dict): disks = [disks]

        reliability = {}
        rels = payload.get('rels') or []
        if isinstance(rels, dict): rels = [rels]
        for r in rels:
            did = str(r.get('DeviceId', ''))
            if did:
                reliability[did] = r

        # 4. Construct unified disk health objects
        for d in disks:
            did = str(d.get('DeviceId', ''))
            model = str(d.get('FriendlyName', f'Disk {did}')).strip()
            media = str(d.get('MediaType', 'SSD')).strip()
            bus = str(d.get('BusType', 'NVMe')).strip()
            full_type = f"{bus} {media}".strip() if bus and bus != 'Unknown' else media
            health = str(d.get('HealthStatus', 'Healthy')).strip()
            op_status = str(d.get('OperationalStatus', 'OK')).strip()
            sz = int(d.get('Size', 0) or 0)
            drives = part_map.get(did, [])

            rel_data = reliability.get(did, {})
            temp = rel_data.get('Temperature')
            wear = rel_data.get('Wear')
            power_hours = rel_data.get('PowerOnHours')
            read_errors = rel_data.get('ReadErrorsTotal')

            # Calculate remaining life %
            remaining_life = None
            if wear is not None:
                remaining_life = max(0, 100 - int(wear))

            # Temperature status
            temp_status = "normal"
            if temp is not None:
                if temp >= 70:
                    temp_status = "danger"
                elif temp >= 55:
                    temp_status = "warning"
                else:
                    temp_status = "good"

            results.append({
                "device_id": did,
                "name": model,
                "media_type": media,
                "bus_type": bus,
                "full_type": full_type,
                "health_status": health,
                "operational_status": op_status,
                "is_healthy": health.lower() in ("healthy", "ok"),
                "size_bytes": sz,
                "size_formatted": format_bytes(sz),
                "drives": drives,
                "can_trim": "ssd" in media.lower() or "nvme" in bus.lower(),
                "temperature": temp,
                "temperature_status": temp_status,
                "wear_percent": wear,
                "remaining_life_percent": remaining_life,
                "power_on_hours": power_hours,
                "read_errors": read_errors,
                "has_admin_metrics": bool(rel_data)
            })

    except Exception as e:
        print(f"[Warning] get_disks_health_smart failed: {e}")

    _cached_disks_smart = results
    _cached_disks_smart_time = now
    return results

# -----------------------------------------------------------------------------
# Persistent Settings & Windows Startup Management
# -----------------------------------------------------------------------------

if getattr(sys, 'frozen', False) and hasattr(sys, '_MEIPASS'):
    _CORE_BASE_DIR = sys._MEIPASS
else:
    _CORE_BASE_DIR = os.path.dirname(os.path.abspath(__file__))

CONFIG_DIR = os.path.join(os.getenv("APPDATA") or _CORE_BASE_DIR, "CleanPCMaster")
CONFIG_FILE = os.path.join(CONFIG_DIR, "settings.json")

DEFAULT_SETTINGS = {
    "auto_clean_ram_enabled": False,
    "clean_threshold_pct": 80.0,
    "cooldown_sec": 180.0,
    "pause_in_game": True,
    "purge_standby": True,
    "empty_working_sets": True,
    "flush_modified": True,
    "skip_foreground": True,
    "start_with_windows": False,
    "ai_profile": "balanced",
    "auto_mux_optimize": True,
}

_VALID_AI_PROFILES = ("balanced", "gaming", "cool_low_spec")
_settings_lock = threading.RLock()


def _resolve_ai_profile(ai_profile: str = None) -> str:
    if ai_profile in _VALID_AI_PROFILES:
        return ai_profile
    saved = load_settings().get("ai_profile", "balanced")
    return saved if saved in _VALID_AI_PROFILES else "balanced"


def load_settings() -> dict:
    """Load settings from persistent JSON file."""
    with _settings_lock:
        settings = dict(DEFAULT_SETTINGS)
        try:
            if os.path.exists(CONFIG_FILE):
                with open(CONFIG_FILE, "r", encoding="utf-8") as f:
                    data = json.load(f)
                    if isinstance(data, dict):
                        settings.update(data)
        except Exception as e:
            print(f"[Settings Warning] Error reading settings: {e}")
        if settings.get("ai_profile") not in _VALID_AI_PROFILES:
            settings["ai_profile"] = "balanced"
        return settings

def save_settings(new_settings: dict) -> bool:
    """Save settings dictionary to persistent JSON file."""
    with _settings_lock:
        try:
            os.makedirs(CONFIG_DIR, exist_ok=True)
            current = load_settings()
            if isinstance(new_settings, dict):
                sanitized = dict(new_settings)
                if "ai_profile" in sanitized and sanitized["ai_profile"] not in _VALID_AI_PROFILES:
                    sanitized["ai_profile"] = "balanced"
                current.update(sanitized)
            with open(CONFIG_FILE, "w", encoding="utf-8") as f:
                json.dump(current, f, indent=2, ensure_ascii=False)
            return True
        except Exception as e:
            print(f"[Settings Warning] Error saving settings: {e}")
            return False

REG_RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"
APP_REG_NAME = "CleanPCMaster"

def get_autostart_status() -> bool:
    """Check if CleanPC Master is configured to start with Windows."""
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, REG_RUN_KEY, 0, winreg.KEY_READ) as key:
            val, _ = winreg.QueryValueEx(key, APP_REG_NAME)
            if val:
                return True
    except Exception:
        pass

    try:
        flags = subprocess.CREATE_NO_WINDOW if hasattr(subprocess, 'CREATE_NO_WINDOW') else 0x08000000
        res = subprocess.run(
            ['schtasks', '/query', '/tn', APP_REG_NAME],
            capture_output=True,
            creationflags=flags
        )
        if res.returncode == 0:
            return True
    except Exception:
        pass

    return False

def get_target_launch_command() -> str:
    """Returns the canonical command line string to launch CleanPC Master in tray mode."""
    if getattr(sys, 'frozen', False):
        exe_path = sys.executable
        return f'"{exe_path}" --tray'

    # If compiled standalone executable exists in dist/CleanPC_Master.exe, prefer it
    compiled_exe = os.path.join(_CORE_BASE_DIR, "dist", "CleanPC_Master.exe")
    if os.path.exists(compiled_exe):
        return f'"{compiled_exe}" --tray'

    python_exe = sys.executable
    pythonw = os.path.join(os.path.dirname(python_exe), "pythonw.exe")
    runner = pythonw if os.path.exists(pythonw) else python_exe
    script_path = os.path.join(_CORE_BASE_DIR, "desktop.py")
    return f'"{runner}" "{script_path}" --tray'

def set_autostart(enable: bool) -> bool:
    """Register or unregister CleanPC Master from Windows startup."""
    try:
        import winreg
        flags = subprocess.CREATE_NO_WINDOW if hasattr(subprocess, 'CREATE_NO_WINDOW') else 0x08000000
        if enable:
            cmd = get_target_launch_command()

            # 1. Register in HKCU Run registry
            try:
                with winreg.OpenKey(winreg.HKEY_CURRENT_USER, REG_RUN_KEY, 0, winreg.KEY_SET_VALUE) as key:
                    winreg.SetValueEx(key, APP_REG_NAME, 0, winreg.REG_SZ, cmd)
            except Exception:
                pass

            # 2. If running as Admin, also create Scheduled Task with highest privilege to ensure UAC bypass on logon
            if is_admin():
                try:
                    subprocess.run(
                        ['schtasks', '/create', '/tn', APP_REG_NAME, '/tr', cmd, '/sc', 'onlogon', '/rl', 'highest', '/f'],
                        capture_output=True,
                        creationflags=flags
                    )
                except Exception:
                    pass
        else:
            # 1. Delete from HKCU Run registry
            try:
                with winreg.OpenKey(winreg.HKEY_CURRENT_USER, REG_RUN_KEY, 0, winreg.KEY_SET_VALUE) as key:
                    winreg.DeleteValue(key, APP_REG_NAME)
            except FileNotFoundError:
                pass
            except Exception:
                pass

            # 2. Delete schtasks if exists
            try:
                subprocess.run(
                    ['schtasks', '/delete', '/tn', APP_REG_NAME, '/f'],
                    capture_output=True,
                    creationflags=flags
                )
            except Exception:
                pass

        save_settings({"start_with_windows": enable})
        return get_autostart_status()
    except Exception as e:
        print(f"[Autostart Error]: {e}")
        return get_autostart_status()

def sync_autostart_target() -> None:
    """
    Self-healing startup synchronizer:
    Ensures that if 'start_with_windows' is enabled, both Registry and Task Scheduler
    point to the exact active executable (CleanPC_Master.exe) rather than obsolete versioned files.
    """
    try:
        settings = load_settings()
        if not settings.get("start_with_windows", False):
            return

        expected_cmd = get_target_launch_command()
        need_update = False

        # 1. Check HKCU Run registry value
        current_reg_val = None
        try:
            import winreg
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, REG_RUN_KEY, 0, winreg.KEY_READ) as key:
                current_reg_val, _ = winreg.QueryValueEx(key, APP_REG_NAME)
        except Exception:
            pass

        # 2. Check Task Scheduler
        flags = subprocess.CREATE_NO_WINDOW if hasattr(subprocess, 'CREATE_NO_WINDOW') else 0x08000000
        schtask_cmd = None
        try:
            res = subprocess.run(
                ['schtasks', '/query', '/tn', APP_REG_NAME, '/fo', 'LIST', '/v'],
                capture_output=True,
                text=True,
                creationflags=flags
            )
            if res.returncode == 0:
                for line in res.stdout.splitlines():
                    if "Task To Run:" in line:
                        schtask_cmd = line.split("Task To Run:", 1)[1].strip()
                        break
        except Exception:
            pass

        # Check for discrepancies or obsolete versions (e.g., _v1.1.exe, _v1.2.exe)
        for check_cmd in [current_reg_val, schtask_cmd]:
            if check_cmd:
                if "_v1." in check_cmd:
                    need_update = True
                    break
                parts = check_cmd.split('"')
                raw_path = parts[1] if len(parts) > 1 else check_cmd.split()[0]
                if not os.path.exists(raw_path):
                    need_update = True
                    break

        if is_admin() and schtask_cmd and schtask_cmd.lower() != expected_cmd.lower():
            need_update = True
        elif current_reg_val and current_reg_val.lower() != expected_cmd.lower():
            need_update = True

        if need_update:
            print(f"[Autostart] Self-healing startup target -> {expected_cmd}")
            set_autostart(True)
    except Exception as e:
        print(f"[Autostart sync warning]: {e}")

# -----------------------------------------------------------------------------
# Zero-Lag Background Real-Time Memory Daemon
# -----------------------------------------------------------------------------

class MemoryAutoCleanDaemon:
    """
    Ultra-lightweight background thread that monitors RAM usage and auto-cleans
    when memory exceeds threshold, enforcing gaming mode and cooldown protection.
    Persists configuration across application restarts.
    """
    def __init__(self):
        settings = load_settings()
        self.enabled = bool(settings.get("auto_clean_ram_enabled", False))
        self.threshold_pct = float(settings.get("clean_threshold_pct", 80.0))
        self.interval_sec = 2.0
        self.cooldown_sec = float(settings.get("cooldown_sec", 180.0))
        self.pause_in_game = bool(settings.get("pause_in_game", True))
        self.purge_standby = bool(settings.get("purge_standby", True))
        self.empty_working_sets = bool(settings.get("empty_working_sets", True))
        self.flush_modified = bool(settings.get("flush_modified", True))
        self.skip_foreground = bool(settings.get("skip_foreground", True))
        self.last_clean_time = 0.0
        self.last_freed_formatted = "0 B"
        self.clean_count = 0
        self.is_running = True
        self.lock = threading.Lock()
        self._wake_event = threading.Event()
        self._thread = threading.Thread(target=self._worker, daemon=True)
        self._thread.start()

    def _worker(self):
        # Set thread priority to IDLE to ensure ZERO impact on system/gaming
        try:
            THREAD_PRIORITY_IDLE = -15
            h_thread = _kernel32.GetCurrentThread()
            _kernel32.SetThreadPriority(h_thread, THREAD_PRIORITY_IDLE)
        except Exception:
            pass

        while self.is_running:
            with self.lock:
                enabled = self.enabled
            if not enabled:
                self._wake_event.wait()
                self._wake_event.clear()
                if not self.is_running:
                    break
                continue
            self._wake_event.wait(timeout=3.0)
            self._wake_event.clear()
            if not self.is_running:
                break

            with self.lock:
                if not self.enabled:
                    continue
                cooldown = self.cooldown_sec
                pause_game = self.pause_in_game
                threshold = self.threshold_pct
                last_time = self.last_clean_time
                purge_standby = self.purge_standby
                empty_working_sets = self.empty_working_sets
                flush_modified = self.flush_modified
                skip_foreground = self.skip_foreground

            # 1. Check if user is in gaming or fullscreen mode
            if pause_game and is_gaming_or_fullscreen():
                continue

            # 2. Check cooldown
            now = time.time()
            if now - last_time < cooldown:
                continue

            # 3. Check memory status
            try:
                mem = get_memory_status()
                if mem["used_percent"] >= threshold:
                    res = clean_memory(
                        purge_standby=purge_standby,
                        empty_working_sets=empty_working_sets,
                        flush_modified=flush_modified,
                        skip_foreground=skip_foreground
                    )
                    with self.lock:
                        self.last_clean_time = now
                        self.last_freed_formatted = res.get("freed_formatted", "0 B")
                        self.clean_count += 1
            except Exception as e:
                print(f"[MemoryDaemon Warning]: {e}")

    def get_config(self) -> dict:
        with self.lock:
            return {
                "enabled": self.enabled,
                "threshold_pct": self.threshold_pct,
                "cooldown_sec": self.cooldown_sec,
                "pause_in_game": self.pause_in_game,
                "purge_standby": self.purge_standby,
                "empty_working_sets": self.empty_working_sets,
                "flush_modified": self.flush_modified,
                "skip_foreground": self.skip_foreground,
                "last_clean_time": self.last_clean_time,
                "last_clean_str": datetime.datetime.fromtimestamp(self.last_clean_time).strftime("%H:%M:%S") if self.last_clean_time > 0 else "Chưa kích hoạt",
                "last_freed_formatted": self.last_freed_formatted,
                "clean_count": self.clean_count
            }

    def update_config(self, enabled=None, threshold_pct=None, cooldown_sec=None, pause_in_game=None,
                      purge_standby=None, empty_working_sets=None, flush_modified=None, skip_foreground=None):
        with self.lock:
            if enabled is not None:
                self.enabled = bool(enabled)
            if threshold_pct is not None:
                self.threshold_pct = float(threshold_pct)
            if cooldown_sec is not None:
                self.cooldown_sec = float(cooldown_sec)
            if pause_in_game is not None:
                self.pause_in_game = bool(pause_in_game)
            if purge_standby is not None:
                self.purge_standby = bool(purge_standby)
            if empty_working_sets is not None:
                self.empty_working_sets = bool(empty_working_sets)
            if flush_modified is not None:
                self.flush_modified = bool(flush_modified)
            if skip_foreground is not None:
                self.skip_foreground = bool(skip_foreground)

            # Persist to disk immediately
            save_settings({
                "auto_clean_ram_enabled": self.enabled,
                "clean_threshold_pct": self.threshold_pct,
                "cooldown_sec": self.cooldown_sec,
                "pause_in_game": self.pause_in_game,
                "purge_standby": self.purge_standby,
                "empty_working_sets": self.empty_working_sets,
                "flush_modified": self.flush_modified,
                "skip_foreground": self.skip_foreground
            })
        self._wake_event.set()
        return self.get_config()

    def stop(self):
        self.is_running = False
        self._wake_event.set()

# Global memory daemon
memory_daemon = MemoryAutoCleanDaemon()


# ==============================================================================
# MODULE 8: PERFORMANCE, GPU (NVIDIA NVAPI) & COOLING OPTIMIZER
# ==============================================================================

TUNING_BACKUP_FILE = os.path.join(CONFIG_DIR, "tuning_backup.json")

_NVAPI_INITIALIZE = 0x0150E828
_NVAPI_UNLOAD = 0xD22BDD7E
_NVAPI_DRS_CREATE_SESSION = 0x0694D52E
_NVAPI_DRS_DESTROY_SESSION = 0xDAD9CFF8
_NVAPI_DRS_LOAD_SETTINGS = 0x375DBD6B
_NVAPI_DRS_SAVE_SETTINGS = 0xFCBC7E14
_NVAPI_DRS_GET_BASE_PROFILE = 0xDA8466A0
_NVAPI_DRS_GET_SETTING = 0x73BF8338
_NVAPI_DRS_SET_SETTING = 0x577DD202
_NVAPI_DRS_DELETE_PROFILE_SETTING = 0xE4A26362
_NVAPI_SETTING_NOT_FOUND = -160


class _NVDRS_BINARY_SETTING(ctypes.Structure):
    _fields_ = [
        ("valueLength", ctypes.c_uint32),
        ("valueData", ctypes.c_uint8 * 4096),
    ]


class _NVDRS_VALUE_UNION(ctypes.Union):
    _fields_ = [
        ("dwordValue", ctypes.c_uint32),
        ("binaryValue", _NVDRS_BINARY_SETTING),
        ("wszValue", ctypes.c_wchar * 2048),
    ]


class _NVDRS_SETTING(ctypes.Structure):
    _fields_ = [
        ("version", ctypes.c_uint32),
        ("settingName", ctypes.c_wchar * 2048),
        ("settingId", ctypes.c_uint32),
        ("settingType", ctypes.c_int),
        ("settingLocation", ctypes.c_int),
        ("isCurrentPredefined", ctypes.c_uint32),
        ("isPredefinedValid", ctypes.c_uint32),
        ("predefinedValue", _NVDRS_VALUE_UNION),
        ("currentValue", _NVDRS_VALUE_UNION),
    ]


_NVDRS_SETTING_VER = (1 << 16) | ctypes.sizeof(_NVDRS_SETTING)


class NvDrsClient:
    """Thin ctypes wrapper for NVIDIA nvapi64.dll Driver Settings (DRS) API."""

    def __init__(self):
        self.nvapi = ctypes.WinDLL("nvapi64.dll")
        self.qi = self.nvapi.nvapi_QueryInterface
        self.qi.restype = ctypes.c_void_p
        self.qi.argtypes = [ctypes.c_uint32]

        self._init = self._fn(_NVAPI_INITIALIZE, ctypes.c_int, [])
        self._unload = self._fn(_NVAPI_UNLOAD, ctypes.c_int, [])
        self._create_session = self._fn(_NVAPI_DRS_CREATE_SESSION, ctypes.c_int, [ctypes.POINTER(ctypes.c_void_p)])
        self._destroy_session = self._fn(_NVAPI_DRS_DESTROY_SESSION, ctypes.c_int, [ctypes.c_void_p])
        self._load_settings = self._fn(_NVAPI_DRS_LOAD_SETTINGS, ctypes.c_int, [ctypes.c_void_p])
        self._save_settings = self._fn(_NVAPI_DRS_SAVE_SETTINGS, ctypes.c_int, [ctypes.c_void_p])
        self._get_base_profile = self._fn(_NVAPI_DRS_GET_BASE_PROFILE, ctypes.c_int, [ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)])
        self._get_setting = self._fn(_NVAPI_DRS_GET_SETTING, ctypes.c_int, [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint32, ctypes.POINTER(_NVDRS_SETTING)])
        self._set_setting = self._fn(_NVAPI_DRS_SET_SETTING, ctypes.c_int, [ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(_NVDRS_SETTING)])
        self._del_setting = self._fn(_NVAPI_DRS_DELETE_PROFILE_SETTING, ctypes.c_int, [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint32])
        self.session = ctypes.c_void_p()
        self.profile = ctypes.c_void_p()

    def _fn(self, fid: int, restype, argtypes):
        addr = self.qi(fid)
        if not addr:
            raise RuntimeError(f"NVAPI function {hex(fid)} not found")
        return ctypes.CFUNCTYPE(restype, *argtypes)(addr)

    def __enter__(self):
        initialized = False
        try:
            if self._init() != 0:
                raise RuntimeError("NvAPI_Initialize failed")
            initialized = True
            if self._create_session(ctypes.byref(self.session)) != 0:
                raise RuntimeError("NvAPI_DRS_CreateSession failed")
            if self._load_settings(self.session) != 0:
                raise RuntimeError("NvAPI_DRS_LoadSettings failed")
            if self._get_base_profile(self.session, ctypes.byref(self.profile)) != 0:
                raise RuntimeError("NvAPI_DRS_GetBaseProfile failed")
            return self
        except Exception:
            if self.session:
                try:
                    self._destroy_session(self.session)
                except Exception:
                    pass
                self.session = ctypes.c_void_p()
            if initialized:
                try:
                    self._unload()
                except Exception:
                    pass
            raise

    def __exit__(self, exc_type, exc, tb):
        if self.session:
            self._destroy_session(self.session)
        try:
            self._unload()
        except Exception:
            pass

    def get_dword(self, sid: int):
        s = _NVDRS_SETTING()
        s.version = _NVDRS_SETTING_VER
        rc = self._get_setting(self.session, self.profile, sid, ctypes.byref(s))
        if rc == _NVAPI_SETTING_NOT_FOUND:
            return None
        if rc != 0:
            raise RuntimeError(f"NvAPI_DRS_GetSetting({hex(sid)}) failed: {rc}")
        return {"value": int(s.currentValue.dwordValue), "location": int(s.settingLocation)}

    def set_dword(self, sid: int, value: int):
        s = _NVDRS_SETTING()
        s.version = _NVDRS_SETTING_VER
        s.settingId = sid
        s.settingType = 0
        s.settingLocation = 0
        s.currentValue.dwordValue = int(value)
        rc = self._set_setting(self.session, self.profile, ctypes.byref(s))
        if rc != 0:
            raise RuntimeError(f"NvAPI_DRS_SetSetting({hex(sid)}, {value}) failed: {rc}")

    def delete_setting(self, sid: int):
        rc = self._del_setting(self.session, self.profile, sid)
        if rc not in (0, _NVAPI_SETTING_NOT_FOUND):
            raise RuntimeError(f"NvAPI_DRS_DeleteProfileSetting({hex(sid)}) failed: {rc}")

    def save(self):
        rc = self._save_settings(self.session)
        if rc != 0:
            raise RuntimeError(f"NvAPI_DRS_SaveSettings failed: {rc}")


_NVIDIA_PROFILE_KEYS = {
    "nv_power_mode": 0x1057EB71,
    "nv_optimus": 0x10F9DC80,
    "nv_optimus_app": 0x10F9DC81,
    "nv_max_fps": 0x10835002,
    "nv_bg_fps": 0x10835016,
    "nv_low_latency": 0x007BA09E,
    "nv_tex_quality": 0x00CE2691,
    "nv_tex_aniso": 0x00E73211,
    "nv_tex_trilinear": 0x002ECAF2,
    "nv_refresh_rate": 0x0064B541,
    "nv_vsync": 0x00A879CF,
    "nv_shader_cache": 0x00AC8497,
}

_POWER_SETTING_GUIDS = {
    "PROCTHROTTLEMIN": ("SUB_PROCESSOR", "893dee8e-2bef-41e0-89c6-b55d0929964c"),
    "PROCTHROTTLEMAX": ("SUB_PROCESSOR", "bc5038f7-23e0-4960-96da-33abaf5935ec"),
    "PERFBOOSTMODE": ("SUB_PROCESSOR", "be337238-0d82-4146-a960-4f3749d470c7"),
    "PROCFREQMAX": ("SUB_PROCESSOR", "75b0ae3f-bce0-45a7-8c89-c9611c25e100"),
    "PROCFREQMAX1": ("SUB_PROCESSOR", "75b0ae3f-bce0-45a7-8c89-c9611c25e101"),
    "CPMINCORES": ("SUB_PROCESSOR", "0cc5b647-c1df-4637-891a-dec35c318583"),
    "ASPM": ("SUB_PCIEXPRESS", "ee12f906-d277-404b-b6da-e5fa1a576df5"),
    "INTEL_GFX": ("44f3beca-a7c0-460e-9df2-bb8b99e0cba6", "3619c3f2-afb2-4afc-b0e9-e7fef372de36"),
    "WIFI_POWER": ("19cbb8fa-5279-450e-9fac-8a3d5fedd0c1", "12bbebe6-58d6-4636-95bb-3217ef867c1a"),
}

_REG_PATHS = {
    "gfx_drivers": (True, r"SYSTEM\CurrentControlSet\Control\GraphicsDrivers"),
    "dwm": (True, r"SOFTWARE\Microsoft\Windows\Dwm"),
    "game_bar": (False, r"Software\Microsoft\GameBar"),
    "game_cfg": (False, r"System\GameConfigStore"),
    "game_dvr": (False, r"Software\Microsoft\Windows\CurrentVersion\GameDVR"),
    "gpu_pref": (False, r"Software\Microsoft\DirectX\UserGpuPreferences"),
    "personalize": (False, r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize"),
    "uwp_bg": (False, r"Software\Microsoft\Windows\CurrentVersion\BackgroundAccessApplications"),
    "edge_policy": (True, r"SOFTWARE\Policies\Microsoft\Edge"),
    "chrome_policy": (True, r"SOFTWARE\Policies\Google\Chrome"),
    "mmcss_sys": (True, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile"),
    "mmcss_games": (True, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile\Tasks\Games"),
    "prio_ctrl": (True, r"SYSTEM\CurrentControlSet\Control\PriorityControl"),
    "delivery_opt": (True, r"SOFTWARE\Policies\Microsoft\Windows\DeliveryOptimization"),
}

_TUNING_GROUPS = [
    {"id": "nvidia", "title": "Card Đồ Họa NVIDIA (Global Profile)", "subtitle": "Kiểm soát nguồn điện, Optimus MUX, Hz màn hình và độ trễ ngay ở tầng driver NVAPI"},
    {"id": "power", "title": "CPU, Core Parking & PCIe Power Plan", "subtitle": "Tối ưu CPU Turbo, Core Parking & PCIe cho lúc cắm sạc (mượt) và dùng pin (mát, bền pin)"},
    {"id": "windows", "title": "Windows Gaming & Tiết Kiệm Tài Nguyên Nền", "subtitle": "HAGS, Windows Game Mode, tắt Xbox DVR & tiến trình nền gây ngốn RAM/CPU"},
    {"id": "network", "title": "Mạng Mạnh & Giảm Ping Game (Low Latency)", "subtitle": "Tối ưu TCP Stack (RSS), gỡ bóp băng thông Windows, chống nhảy ping Wi-Fi & tắt P2P Update"},
]


def _winreg_root(is_hklm: bool):
    import winreg
    return winreg.HKEY_LOCAL_MACHINE if is_hklm else winreg.HKEY_CURRENT_USER


def _reg_read(path_key: str, value_name: str, default=None):
    import winreg
    is_hklm, subkey = _REG_PATHS[path_key]
    try:
        with winreg.OpenKey(_winreg_root(is_hklm), subkey, 0, winreg.KEY_READ) as key:
            val, _ = winreg.QueryValueEx(key, value_name)
            return val
    except OSError:
        return default


def _reg_write_dword(path_key: str, value_name: str, value: int):
    import winreg
    is_hklm, subkey = _REG_PATHS[path_key]
    with winreg.CreateKeyEx(_winreg_root(is_hklm), subkey, 0, winreg.KEY_SET_VALUE) as key:
        winreg.SetValueEx(key, value_name, 0, winreg.REG_DWORD, int(value))


def _reg_write_str(path_key: str, value_name: str, value: str):
    import winreg
    is_hklm, subkey = _REG_PATHS[path_key]
    with winreg.CreateKeyEx(_winreg_root(is_hklm), subkey, 0, winreg.KEY_SET_VALUE) as key:
        winreg.SetValueEx(key, value_name, 0, winreg.REG_SZ, str(value))


def _reg_delete_value(path_key: str, value_name: str):
    import winreg
    is_hklm, subkey = _REG_PATHS[path_key]
    try:
        with winreg.OpenKey(_winreg_root(is_hklm), subkey, 0, winreg.KEY_SET_VALUE) as key:
            winreg.DeleteValue(key, value_name)
    except OSError:
        pass


def _merge_dx_global_settings(existing: str, enable_vrr: bool) -> str:
    """Update SwapEffectUpgradeEnable & VRROptimizeEnable without clobbering other DirectX flags."""
    pairs = {}
    if existing:
        for chunk in str(existing).split(";"):
            if "=" in chunk:
                k, v = chunk.split("=", 1)
                k = k.strip()
                if k:
                    pairs[k] = v.strip()
    target = "1" if enable_vrr else "0"
    pairs["SwapEffectUpgradeEnable"] = target
    pairs["VRROptimizeEnable"] = target
    return ";".join(f"{k}={v}" for k, v in pairs.items()) + ";"


def _run_powercfg(args: list, timeout: int = 5) -> str:
    flags = subprocess.CREATE_NO_WINDOW if hasattr(subprocess, "CREATE_NO_WINDOW") else 0x08000000
    res = subprocess.run(
        ["powercfg"] + args,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="ignore",
        creationflags=flags,
        timeout=timeout,
    )
    if res.returncode != 0 and args[:1] != ["-attributes"]:
        raise RuntimeError(res.stderr.strip() or res.stdout.strip() or f"powercfg {args[0]} failed")
    return res.stdout


def _query_powercfg_all() -> dict:
    """Read active power scheme name and AC/DC indices via native powrprof.dll (~4ms), falling back to powercfg."""
    try:
        import uuid

        class _GUID(ctypes.Structure):
            _fields_ = [
                ("Data1", ctypes.c_uint32),
                ("Data2", ctypes.c_uint16),
                ("Data3", ctypes.c_uint16),
                ("Data4", ctypes.c_ubyte * 8),
            ]

        def _to_guid(s: str) -> _GUID:
            u = uuid.UUID(s)
            g = _GUID()
            g.Data1, g.Data2, g.Data3 = u.fields[0], u.fields[1], u.fields[2]
            g.Data4 = (ctypes.c_ubyte * 8)(*u.bytes[8:])
            return g

        sub_alias = {
            "SUB_PROCESSOR": "54533251-82be-4824-96c1-47b60b740d00",
            "SUB_PCIEXPRESS": "501a4d13-42af-4429-9fd1-a8218c268e20",
        }
        pp = ctypes.WinDLL("powrprof.dll")
        k32 = ctypes.WinDLL("kernel32.dll")
        k32.LocalFree.argtypes = [ctypes.c_void_p]
        k32.LocalFree.restype = ctypes.c_void_p

        sp = ctypes.c_void_p()
        if pp.PowerGetActiveScheme(None, ctypes.byref(sp)) == 0 and sp.value:
            try:
                scheme_name = "Balanced"
                sz = ctypes.c_uint32(0)
                pp.PowerReadFriendlyName(None, sp, None, None, None, ctypes.byref(sz))
                if sz.value >= 2:
                    buf = ctypes.create_unicode_buffer(max(1, sz.value // 2))
                    if pp.PowerReadFriendlyName(None, sp, None, None, buf, ctypes.byref(sz)) == 0 and buf.value:
                        scheme_name = buf.value.strip()

                values = {}
                for key, (sub, guid) in _POWER_SETTING_GUIDS.items():
                    sg = _to_guid(sub_alias.get(sub, sub))
                    gg = _to_guid(guid)
                    ac = ctypes.c_uint32(0)
                    dc = ctypes.c_uint32(0)
                    rc_ac = pp.PowerReadACValueIndex(None, sp, ctypes.byref(sg), ctypes.byref(gg), ctypes.byref(ac))
                    rc_dc = pp.PowerReadDCValueIndex(None, sp, ctypes.byref(sg), ctypes.byref(gg), ctypes.byref(dc))
                    values[key] = {
                        "ac": int(ac.value) if rc_ac == 0 else None,
                        "dc": int(dc.value) if rc_dc == 0 else None,
                    }
                return {"scheme_name": scheme_name, "values": values}
            finally:
                k32.LocalFree(sp)
    except Exception:
        pass

    out = _run_powercfg(["/qh", "SCHEME_CURRENT"], timeout=6)
    scheme_name = "Balanced"
    m_scheme = re.search(r"Power Scheme GUID:\s*[0-9a-fA-F-]+\s*\((.+?)\)", out)
    if m_scheme:
        scheme_name = m_scheme.group(1).strip()

    guid_to_key = {guid.lower(): key for key, (_, guid) in _POWER_SETTING_GUIDS.items()}
    values = {key: {"ac": None, "dc": None} for key in _POWER_SETTING_GUIDS}
    current_key = None

    for line in out.splitlines():
        m_guid = re.search(r"Power Setting GUID:\s*([0-9a-fA-F-]{36})", line)
        if m_guid:
            current_key = guid_to_key.get(m_guid.group(1).lower())
            continue
        if not current_key:
            continue
        m_ac = re.search(r"Current AC Power Setting Index:\s*0x([0-9a-fA-F]+)", line)
        if m_ac:
            values[current_key]["ac"] = int(m_ac.group(1), 16)
            continue
        m_dc = re.search(r"Current DC Power Setting Index:\s*0x([0-9a-fA-F]+)", line)
        if m_dc:
            values[current_key]["dc"] = int(m_dc.group(1), 16)
            current_key = None

    return {"scheme_name": scheme_name, "values": values}


def _set_powercfg_pair(setting_key: str, ac=None, dc=None):
    sub, guid = _POWER_SETTING_GUIDS[setting_key]
    if setting_key in ("PERFBOOSTMODE", "PROCFREQMAX", "PROCFREQMAX1", "CPMINCORES"):
        try:
            _run_powercfg(["-attributes", sub, guid, "-ATTRIB_HIDE"])
        except Exception:
            pass
    if ac is not None:
        _run_powercfg(["/setacvalueindex", "SCHEME_CURRENT", sub, guid, str(int(ac))])
    if dc is not None:
        _run_powercfg(["/setdcvalueindex", "SCHEME_CURRENT", sub, guid, str(int(dc))])
    _run_powercfg(["/setactive", "SCHEME_CURRENT"])


_TCPIP_IFACES_SUBKEY = r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces"


def _is_valid_ip_value(val) -> bool:
    if isinstance(val, (list, tuple)):
        return any(_is_valid_ip_value(item) for item in val)
    if isinstance(val, str):
        s = val.strip()
        return bool(s and s != "0.0.0.0" and "." in s)
    return False


def _get_active_tcpip_interfaces() -> list:
    """Return GUID subkey names under Tcpip\\Parameters\\Interfaces with a valid active IP."""
    import winreg
    active = []
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, _TCPIP_IFACES_SUBKEY, 0, winreg.KEY_READ) as root:
            idx = 0
            while True:
                try:
                    sub = winreg.EnumKey(root, idx)
                    idx += 1
                    with winreg.OpenKey(root, sub, 0, winreg.KEY_READ) as sk:
                        has_ip = False
                        for val_name in ("DhcpIPAddress", "IPAddress"):
                            try:
                                val, _ = winreg.QueryValueEx(sk, val_name)
                                if _is_valid_ip_value(val):
                                    has_ip = True
                                    break
                            except OSError:
                                pass
                        if has_ip:
                            active.append(sub)
                except OSError:
                    break
    except OSError:
        pass
    return active


def _read_nagle_disabled(ifaces: list) -> bool:
    """Return True if all active interfaces have TcpAckFrequency=1 and TCPNoDelay=1."""
    if not ifaces:
        return False
    import winreg
    for iface in ifaces:
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, f"{_TCPIP_IFACES_SUBKEY}\\{iface}", 0, winreg.KEY_READ) as sk:
                ack, _ = winreg.QueryValueEx(sk, "TcpAckFrequency")
                nodelay, _ = winreg.QueryValueEx(sk, "TCPNoDelay")
                if int(ack) != 1 or int(nodelay) != 1:
                    return False
        except OSError:
            return False
    return True


def _set_nagle_disabled(ifaces: list, enable: bool):
    """Enable or disable Nagle's algorithm across active TCP/IP interfaces."""
    import winreg
    for iface in ifaces:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, f"{_TCPIP_IFACES_SUBKEY}\\{iface}", 0, winreg.KEY_SET_VALUE) as sk:
            if enable:
                winreg.SetValueEx(sk, "TcpAckFrequency", 0, winreg.REG_DWORD, 1)
                winreg.SetValueEx(sk, "TCPNoDelay", 0, winreg.REG_DWORD, 1)
            else:
                for name in ("TcpAckFrequency", "TCPNoDelay"):
                    try:
                        winreg.DeleteValue(sk, name)
                    except OSError:
                        pass


def _query_netsh_tcp() -> dict:
    """Query global TCP stack parameters via netsh int tcp show global."""
    info = {"available": False, "autotuninglevel": None, "rss": None, "ecncapability": None}
    try:
        flags = subprocess.CREATE_NO_WINDOW if hasattr(subprocess, "CREATE_NO_WINDOW") else 0x08000000
        res = subprocess.run(
            ["netsh", "int", "tcp", "show", "global"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="ignore",
            creationflags=flags,
            timeout=4,
        )
        if res.returncode != 0 or not res.stdout:
            return info
        for line in res.stdout.splitlines():
            if ":" not in line:
                continue
            k, v = line.split(":", 1)
            kl = k.strip().lower()
            vl = v.strip().lower()
            if "auto-tuning" in kl or "autotuning" in kl:
                info["autotuninglevel"] = vl
            elif "receive-side scaling" in kl or kl == "rss":
                info["rss"] = vl
            elif "ecn" in kl:
                info["ecncapability"] = vl
        info["available"] = any(info[x] is not None for x in ("autotuninglevel", "rss", "ecncapability"))
    except Exception:
        pass
    return info


def _apply_netsh_tcp_optimal(enable: bool, overrides: dict = None):
    """Configure netsh global TCP stack parameters for low-latency gaming or restore defaults."""
    flags = subprocess.CREATE_NO_WINDOW if hasattr(subprocess, "CREATE_NO_WINDOW") else 0x08000000
    params = dict(overrides) if overrides else {
        "autotuninglevel": "normal",
        "rss": "enabled",
        "ecncapability": "disabled" if enable else "default",
    }
    args = ["netsh", "int", "tcp", "set", "global"]
    for key in ("autotuninglevel", "rss", "ecncapability"):
        val = params.get(key)
        if val:
            args.append(f"{key}={val}")
    if len(args) <= 5:
        return
    res = subprocess.run(
        args,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="ignore",
        creationflags=flags,
        timeout=5,
    )
    if res.returncode != 0:
        msg = (res.stderr or res.stdout or f"netsh failed ({res.returncode})").strip()
        low = msg.lower()
        if any(tok in low for tok in ("elevation", "administrator", "access is denied", "denied", "privilege")):
            raise PermissionError(msg)
        raise RuntimeError(msg)


_DNS_PRESETS = {
    "cloudflare": ("Cloudflare DNS", ("1.1.1.1", "1.0.0.1")),
    "google": ("Google DNS", ("8.8.8.8", "8.8.4.4")),
    "quad9": ("Quad9 DNS", ("9.9.9.9", "149.112.112.112")),
}


def ping_dns_servers() -> dict:
    """Measure TCP/53 connect latency in parallel for Cloudflare, Google, and Quad9 DNS."""
    def _probe(preset_id: str) -> dict:
        name, ips = _DNS_PRESETS[preset_id]
        primary_ip = ips[0]
        samples = []
        for _ in range(2):
            sock = None
            t0 = time.perf_counter()
            try:
                sock = socket.create_connection((primary_ip, 53), timeout=1.0)
                samples.append((time.perf_counter() - t0) * 1000.0)
            except OSError:
                pass
            finally:
                if sock is not None:
                    try:
                        sock.close()
                    except OSError:
                        pass
        avg_ms = round(sum(samples) / len(samples), 1) if samples else None
        return {
            "id": preset_id,
            "name": name,
            "ip": primary_ip,
            "secondary": ips[1],
            "latency_ms": avg_ms,
            "reachable": avg_ms is not None,
        }

    order = ["cloudflare", "google", "quad9"]
    with ThreadPoolExecutor(max_workers=3) as pool:
        results = list(pool.map(_probe, order))

    reachable = [s for s in results if s["reachable"]]
    best = min(reachable, key=lambda s: s["latency_ms"]) if reachable else None
    return {
        "servers": results,
        "best_id": best["id"] if best else None,
        "best_name": best["name"] if best else None,
        "best_ip": best["ip"] if best else None,
        "best_ms": best["latency_ms"] if best else None,
    }


def apply_dns_preset(preset: str) -> dict:
    """Apply DNS preset ('cloudflare', 'google', 'quad9', or 'auto') to active Up adapters."""
    key = (preset or "").strip().lower()
    if key != "auto" and key not in _DNS_PRESETS:
        return {"success": False, "need_admin": False, "message": f"Preset DNS không hợp lệ: {preset}"}

    if key == "auto":
        dns_action = "Set-DnsClientServerAddress -InterfaceIndex $a.ifIndex -ResetServerAddresses"
        done_msg = "Đã khôi phục DNS tự động (DHCP) và xóa bộ nhớ đệm DNS."
    else:
        name, ips = _DNS_PRESETS[key]
        dns_action = f"Set-DnsClientServerAddress -InterfaceIndex $a.ifIndex -ServerAddresses @('{ips[0]}','{ips[1]}')"
        done_msg = f"Đã đổi DNS sang {name} ({ips[0]} / {ips[1]}) và xóa DNS Cache!"

    ps_script = (
        "$ErrorActionPreference = 'Stop'; "
        "$adapters = @(Get-NetAdapter | Where-Object { "
        "$_.Status -eq 'Up' -and $_.InterfaceDescription -notmatch 'Loopback|Virtual|Hyper-V|WSL|TAP|VPN|Bluetooth' "
        "}); "
        "if ($adapters.Count -eq 0) { "
        "$adapters = @(Get-NetAdapter | Where-Object { $_.Status -eq 'Up' -and $_.InterfaceDescription -notmatch 'Loopback' }) "
        "}; "
        "if ($adapters.Count -eq 0) { throw 'NO_ACTIVE_ADAPTER' }; "
        "$applied = 0; $lastErr = ''; "
        "foreach ($a in $adapters) { "
        f"try {{ {dns_action}; $applied++ }} catch {{ $lastErr = $_.Exception.Message }} "
        "}; "
        "if ($applied -eq 0) { if ($lastErr) { throw $lastErr } else { throw 'DNS_APPLY_FAILED' } }; "
        "ipconfig /flushdns | Out-Null"
    )
    try:
        flags = subprocess.CREATE_NO_WINDOW if hasattr(subprocess, "CREATE_NO_WINDOW") else 0x08000000
        startupinfo = subprocess.STARTUPINFO()
        startupinfo.dwFlags |= subprocess.STARTF_USESHOWWINDOW
        startupinfo.wShowWindow = 0
        res = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", ps_script],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="ignore",
            timeout=10,
            creationflags=flags,
            startupinfo=startupinfo,
        )
        if res.returncode != 0:
            err = (res.stderr or res.stdout or "").strip()
            low = err.lower()
            need_adm = (not is_admin()) or ("access" in low and "denied" in low) or "permission" in low or "elevation" in low
            if "no_active_adapter" in low:
                return {"success": False, "need_admin": False, "message": "Không tìm thấy kết nối mạng đang hoạt động."}
            return {
                "success": False,
                "need_admin": need_adm,
                "message": "Đổi DNS hệ thống yêu cầu quyền Administrator." if need_adm else f"Không thể đổi DNS: {err}",
            }
        return {"success": True, "need_admin": False, "preset": key, "message": done_msg}
    except Exception as e:
        return {"success": False, "need_admin": not is_admin(), "message": str(e)}


_SAFE_IGPU_OFFLOAD_EXES = {
    "chrome.exe", "msedge.exe", "browser.exe", "brave.exe", "opera.exe",
    "code.exe", "antigravity.exe", "idman.exe", "idmlite.exe",
    "discord.exe", "msedgewebview2.exe", "steamwebhelper.exe",
    "nicg mod launcher.exe",
}


def _discover_offload_apps() -> list:
    """Detect installed browsers, IDEs, Discord, WebView2, and downloaders for iGPU routing."""
    local_app = os.environ.get("LOCALAPPDATA", "")
    prog_files = os.environ.get("ProgramFiles", r"C:\Program Files")
    prog_x86 = os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")

    static_candidates = [
        ("Google Chrome", os.path.join(prog_files, r"Google\Chrome\Application\chrome.exe")),
        ("Microsoft Edge", os.path.join(prog_x86, r"Microsoft\Edge\Application\msedge.exe")),
        ("Cốc Cốc Browser", os.path.join(local_app, r"CocCoc\Browser\Application\browser.exe")),
        ("Brave Browser", os.path.join(prog_files, r"BraveSoftware\Brave-Browser\Application\brave.exe")),
        ("Opera Browser", os.path.join(local_app, r"Programs\Opera\opera.exe")),
        ("Visual Studio Code", os.path.join(local_app, r"Programs\Microsoft VS Code\Code.exe")),
        ("Antigravity IDE", os.path.join(local_app, r"Programs\Antigravity\Antigravity.exe")),
        ("Antigravity IDE", os.path.join(prog_files, r"Antigravity\Antigravity.exe")),
        ("IDM Downloader", os.path.join(prog_x86, r"Internet Download Manager\IDMan.exe")),
    ]

    found = {}
    for label, path in static_candidates:
        if path and os.path.isfile(path):
            found[path.lower()] = (label, path)

    # Dynamically detect NicG Mod Launcher across available fixed drives & standard folders
    nicg_rel = os.path.join("NG Launcher", "App", "NicG Mod Launcher", "NicG Mod Launcher.exe")
    nicg_bases = [local_app, prog_files, prog_x86]
    try:
        for drv in get_system_drives():
            root = drv.get("mount") or drv.get("root") or ""
            if root:
                nicg_bases.append(root)
    except Exception:
        pass
    for base in nicg_bases:
        if not base:
            continue
        cand = os.path.join(base, nicg_rel)
        if os.path.isfile(cand):
            found[cand.lower()] = ("NicG Mod Launcher", cand)

    for pattern, label in [
        (os.path.join(local_app, r"Discord\app-*\Discord.exe"), "Discord"),
        (os.path.join(prog_x86, r"Microsoft\EdgeWebView\Application\*\msedgewebview2.exe"), "Edge WebView2 Runtime"),
    ]:
        for path in glob.glob(pattern):
            if os.path.isfile(path):
                found[path.lower()] = (label, path)

    # Read UserGpuPreferences only for known safe 2D/background apps (never hijack games onto iGPU)
    import winreg
    existing_prefs = {}
    try:
        _, subkey = _REG_PATHS["gpu_pref"]
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, subkey, 0, winreg.KEY_READ) as key:
            idx = 0
            while True:
                try:
                    name, val, _ = winreg.EnumValue(key, idx)
                    idx += 1
                    if name.lower().endswith(".exe"):
                        existing_prefs[name.lower()] = (name, str(val))
                        if (
                            name.lower() not in found
                            and os.path.basename(name).lower() in _SAFE_IGPU_OFFLOAD_EXES
                            and os.path.isfile(name)
                        ):
                            found[name.lower()] = (os.path.basename(name), name)
                except OSError:
                    break
    except OSError:
        pass

    apps = []
    for norm_path, (label, path) in sorted(found.items(), key=lambda kv: kv[1][0].lower()):
        pref_val = existing_prefs.get(norm_path, (path, ""))[1]
        is_igpu = "GpuPreference=1" in pref_val
        apps.append({
            "name": label,
            "exe_name": os.path.basename(path),
            "path": path,
            "current_pref": pref_val or "Mặc định Windows",
            "is_igpu": is_igpu,
        })
    return apps


def _find_conflicting_igpu_prefs() -> list:
    """List UserGpuPreferences EXE entries forced to iGPU (GpuPreference=1) that conflict with dGPU-only MUX."""
    import winreg
    conflicts = []
    try:
        _, subkey = _REG_PATHS["gpu_pref"]
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, subkey, 0, winreg.KEY_READ) as key:
            idx = 0
            while True:
                try:
                    name, val, _ = winreg.EnumValue(key, idx)
                    idx += 1
                    if name.lower().endswith(".exe") and "gpupreference=1" in str(val).lower():
                        conflicts.append(name)
                except OSError:
                    break
    except OSError:
        pass
    return conflicts


def _clear_conflicting_igpu_prefs() -> int:
    """Remove GpuPreference=1 entries so apps render directly on dGPU without DWM/PCIe copyback."""
    conflicts = _find_conflicting_igpu_prefs()
    removed = 0
    for name in conflicts:
        try:
            _reg_delete_value("gpu_pref", name)
            removed += 1
        except Exception:
            pass
    return removed


def _ensure_games_high_perf_gpu() -> int:
    """Route detected games to High-Performance dGPU (GpuPreference=2) and fix misrouted game EXEs."""
    import winreg
    updated = 0

    try:
        _, subkey = _REG_PATHS["gpu_pref"]
        to_fix = []
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, subkey, 0, winreg.KEY_READ) as key:
            idx = 0
            while True:
                try:
                    name, val, _ = winreg.EnumValue(key, idx)
                    idx += 1
                    if name.lower().endswith(".exe"):
                        exe_base = os.path.basename(name).lower()
                        if exe_base not in _SAFE_IGPU_OFFLOAD_EXES and "gpupreference=1" in str(val).lower():
                            to_fix.append(name)
                except OSError:
                    break
        for exe_path in to_fix:
            _reg_write_str("gpu_pref", exe_path, "GpuPreference=2;")
            updated += 1
    except OSError:
        pass

    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"System\GameConfigStore\Children", 0, winreg.KEY_READ) as root_key:
            idx = 0
            while True:
                try:
                    sub = winreg.EnumKey(root_key, idx)
                    idx += 1
                    with winreg.OpenKey(root_key, sub, 0, winreg.KEY_READ) as sk:
                        try:
                            exe_path, _ = winreg.QueryValueEx(sk, "MatchedExeFullPath")
                        except OSError:
                            continue
                    if not exe_path:
                        continue
                    exe_str = str(exe_path).strip()
                    exe_base = os.path.basename(exe_str).lower()
                    if (
                        exe_base.endswith(".exe")
                        and exe_base not in _SAFE_IGPU_OFFLOAD_EXES
                        and os.path.isfile(exe_str)
                    ):
                        cur_pref = str(_reg_read("gpu_pref", exe_str, "") or "")
                        if "GpuPreference=2;" not in cur_pref:
                            _reg_write_str("gpu_pref", exe_str, "GpuPreference=2;")
                            updated += 1
                except OSError:
                    break
    except OSError:
        pass

    return updated


def _get_display_refresh_hz() -> int:
    """Detect highest active monitor refresh rate (Hz) across all connected displays."""
    class _DISPLAY_DEVICEW(ctypes.Structure):
        _fields_ = [
            ("cb", ctypes.c_uint32),
            ("DeviceName", ctypes.c_wchar * 32),
            ("DeviceString", ctypes.c_wchar * 128),
            ("StateFlags", ctypes.c_uint32),
            ("DeviceID", ctypes.c_wchar * 128),
            ("DeviceKey", ctypes.c_wchar * 128),
        ]

    class _DEVMODEW(ctypes.Structure):
        _fields_ = [
            ("dmDeviceName", ctypes.c_wchar * 32),
            ("dmSpecVersion", ctypes.c_uint16),
            ("dmDriverVersion", ctypes.c_uint16),
            ("dmSize", ctypes.c_uint16),
            ("dmDriverExtra", ctypes.c_uint16),
            ("dmFields", ctypes.c_uint32),
            ("dmPositionX", ctypes.c_int32),
            ("dmPositionY", ctypes.c_int32),
            ("dmDisplayOrientation", ctypes.c_uint32),
            ("dmDisplayFixedOutput", ctypes.c_uint32),
            ("dmColor", ctypes.c_int16),
            ("dmDuplex", ctypes.c_int16),
            ("dmYResolution", ctypes.c_int16),
            ("dmTTOption", ctypes.c_int16),
            ("dmCollate", ctypes.c_int16),
            ("dmFormName", ctypes.c_wchar * 32),
            ("dmLogPixels", ctypes.c_uint16),
            ("dmBitsPerPel", ctypes.c_uint32),
            ("dmPelsWidth", ctypes.c_uint32),
            ("dmPelsHeight", ctypes.c_uint32),
            ("dmDisplayFlags", ctypes.c_uint32),
            ("dmDisplayFrequency", ctypes.c_uint32),
        ]

    max_hz = 0
    try:
        user32 = ctypes.windll.user32
        dd = _DISPLAY_DEVICEW()
        dd.cb = ctypes.sizeof(_DISPLAY_DEVICEW)
        idx = 0
        while user32.EnumDisplayDevicesW(None, idx, ctypes.byref(dd), 0):
            idx += 1
            # DISPLAY_DEVICE_ACTIVE = 0x1
            if dd.StateFlags & 0x1:
                dm = _DEVMODEW()
                dm.dmSize = ctypes.sizeof(_DEVMODEW)
                if user32.EnumDisplaySettingsW(dd.DeviceName, -1, ctypes.byref(dm)):
                    max_hz = max(max_hz, int(dm.dmDisplayFrequency))
        if max_hz == 0:
            dm = _DEVMODEW()
            dm.dmSize = ctypes.sizeof(_DEVMODEW)
            if user32.EnumDisplaySettingsW(None, -1, ctypes.byref(dm)):
                max_hz = int(dm.dmDisplayFrequency)
    except Exception:
        pass
    return max_hz


def _get_display_mux_info() -> dict:
    """Inspect active vs. available GPUs via EnumDisplayDevicesW to detect MUX dGPU lock and iGPU vendor."""
    class _DISPLAY_DEVICEW(ctypes.Structure):
        _fields_ = [
            ("cb", ctypes.c_uint32),
            ("DeviceName", ctypes.c_wchar * 32),
            ("DeviceString", ctypes.c_wchar * 128),
            ("StateFlags", ctypes.c_uint32),
            ("DeviceID", ctypes.c_wchar * 128),
            ("DeviceKey", ctypes.c_wchar * 128),
        ]

    active_primary = ""
    active_any = ""
    seen_adapters = []
    try:
        user32 = ctypes.windll.user32
        dd = _DISPLAY_DEVICEW()
        dd.cb = ctypes.sizeof(_DISPLAY_DEVICEW)
        idx = 0
        while user32.EnumDisplayDevicesW(None, idx, ctypes.byref(dd), 0):
            idx += 1
            name = (dd.DeviceString or "").strip()
            if name and name not in seen_adapters:
                seen_adapters.append(name)
            flags = int(dd.StateFlags)
            if (flags & 0x5) == 0x5 and not active_primary:
                active_primary = name
            if (flags & 0x1) and not active_any:
                active_any = name
    except Exception:
        pass

    active_gpu = active_primary or active_any
    has_nvidia = any("nvidia" in a.lower() for a in seen_adapters)
    igpu_name = next(
        (
            a for a in seen_adapters
            if "intel" in a.lower() or (("amd" in a.lower() or "radeon" in a.lower()) and has_nvidia)
        ),
        "",
    )
    has_igpu = bool(igpu_name)
    if igpu_name:
        low = igpu_name.lower()
        igpu_short = "Intel iGPU" if "intel" in low else ("AMD iGPU" if ("amd" in low or "radeon" in low) else "iGPU")
    else:
        igpu_short = "iGPU"

    dgpu_only_active = bool(has_nvidia and has_igpu and "nvidia" in active_gpu.lower())
    if dgpu_only_active:
        mode_label = "NVIDIA GPU only (Khóa card rời)"
    elif has_nvidia and has_igpu:
        mode_label = "Optimus / Hybrid iGPU"
    else:
        mode_label = active_gpu or "Mặc định"

    return {
        "active_gpu": active_gpu,
        "has_nvidia": has_nvidia,
        "has_igpu": has_igpu,
        "igpu_name": igpu_name,
        "igpu_short": igpu_short,
        "dgpu_only_active": dgpu_only_active,
        "mode_label": mode_label,
    }


class _SYSTEM_POWER_STATUS(ctypes.Structure):
    _fields_ = [
        ("ACLineStatus", ctypes.c_ubyte),
        ("BatteryFlag", ctypes.c_ubyte),
        ("BatteryLifePercent", ctypes.c_ubyte),
        ("SystemStatusFlag", ctypes.c_ubyte),
        ("BatteryLifeTime", ctypes.c_uint32),
        ("BatteryFullLifeTime", ctypes.c_uint32),
    ]


def _get_hardware_profile(telemetry: dict = None, display_mux: dict = None) -> dict:
    """Detect machine form factor (Laptop vs Desktop PC), CPU/GPU class, and dynamic AI tuning targets."""
    import winreg
    is_laptop = False
    ac_plugged = True
    try:
        sps = _SYSTEM_POWER_STATUS()
        if _kernel32.GetSystemPowerStatus(ctypes.byref(sps)):
            is_laptop = sps.BatteryFlag not in (128, 255)
            ac_plugged = (sps.ACLineStatus == 1)
    except Exception:
        pass

    cpu_name = "CPU Windows"
    cpu_base_mhz = 0
    logical_cores = os.cpu_count() or 0
    try:
        with winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            r"HARDWARE\DESCRIPTION\System\CentralProcessor\0",
            0,
            winreg.KEY_READ,
        ) as key:
            val_name, _ = winreg.QueryValueEx(key, "ProcessorNameString")
            cpu_name = " ".join(str(val_name).split())
            try:
                val_mhz, _ = winreg.QueryValueEx(key, "~MHz")
                cpu_base_mhz = int(val_mhz)
            except OSError:
                pass
    except OSError:
        pass

    low_cpu = cpu_name.lower()
    if "intel" in low_cpu:
        cpu_vendor = "Intel"
    elif "amd" in low_cpu or "ryzen" in low_cpu or "athlon" in low_cpu or "epyc" in low_cpu:
        cpu_vendor = "AMD"
    else:
        cpu_vendor = "Unknown"

    is_u_series = bool(re.search(r"(\d{4,5}u\b|\bu\d{3,4}\b)", low_cpu))
    is_high_perf_cpu = bool(
        re.search(r"(i[579]-|ryzen\s*[579]|core\(tm\)\s*ultra|\d{4,5}h[xk]?|\d{4,5}hs)", low_cpu)
    ) and not is_u_series
    is_high_perf_laptop = bool(is_laptop and is_high_perf_cpu)

    gpu_name = ((telemetry or {}).get("name") or "").lower()
    is_rtx_gpu = bool(re.search(r"rtx\s*[2345]\d{3}", gpu_name))
    is_rtx_40_plus = bool(re.search(r"rtx\s*[45]\d{3}", gpu_name))
    has_nvidia = bool((display_mux or {}).get("has_nvidia") or (telemetry or {}).get("available"))
    has_igpu = bool((display_mux or {}).get("has_igpu"))
    dgpu_only = bool((display_mux or {}).get("dgpu_only_active"))

    total_ram_gb = 0.0
    try:
        total_ram_gb = round(get_memory_status()["total_bytes"] / (1024**3), 1)
    except Exception:
        pass

    if (telemetry or {}).get("available") and (telemetry or {}).get("name"):
        primary_gpu_name = telemetry["name"]
    else:
        primary_gpu_name = (display_mux or {}).get("active_gpu") or (display_mux or {}).get("igpu_name") or "Generic GPU"

    low_pgpu = primary_gpu_name.lower()
    if any(k in low_pgpu for k in ("nvidia", "geforce", "rtx", "gtx", "quadro")):
        gpu_vendor = "NVIDIA"
    elif "amd" in low_pgpu or "radeon" in low_pgpu:
        gpu_vendor = "AMD"
    elif any(k in low_pgpu for k in ("intel", "uhd", "iris", "arc")):
        gpu_vendor = "Intel"
    else:
        gpu_vendor = "Generic"

    is_low_spec = bool(total_ram_gb <= 8.5 or logical_cores <= 4)
    if is_low_spec:
        hardware_tier = "low_spec"
    elif is_high_perf_laptop:
        hardware_tier = "gaming_laptop"
    elif is_laptop:
        hardware_tier = "office_laptop"
    else:
        hardware_tier = "desktop"

    if not is_laptop:
        form_factor_label = "Desktop PC (Máy bàn)"
    elif is_high_perf_laptop:
        form_factor_label = "Laptop Gaming / Hiệu năng cao"
    else:
        form_factor_label = "Laptop Văn phòng / Mỏng nhẹ"

    if is_high_perf_laptop and cpu_base_mhz >= 1800:
        raw_bal = int(round((cpu_base_mhz + 900) / 100.0) * 100)
        recommended_freq_cap = max(cpu_base_mhz + 300, max(3600, min(4200, raw_bal)))
        recommended_freq_cap_gaming = max(4000, min(4600, recommended_freq_cap + 400))
        recommended_freq_cap_cool = max(cpu_base_mhz, recommended_freq_cap - 300)
    elif is_high_perf_laptop:
        recommended_freq_cap = 3800
        recommended_freq_cap_gaming = 4200
        recommended_freq_cap_cool = 3500
    else:
        recommended_freq_cap = 0
        recommended_freq_cap_gaming = 0
        recommended_freq_cap_cool = 0

    recommended_hags = bool(is_rtx_gpu)
    recommended_boost_dc = bool(is_laptop and not has_nvidia)
    recommended_max_dc = 85 if (is_laptop and not has_nvidia) else 100
    can_offload_igpu = bool(has_nvidia and has_igpu and not dgpu_only)

    return {
        "cpu_name": cpu_name,
        "cpu_vendor": cpu_vendor,
        "cpu_base_mhz": cpu_base_mhz,
        "logical_cores": logical_cores,
        "total_ram_gb": total_ram_gb,
        "gpu_vendor": gpu_vendor,
        "primary_gpu_name": primary_gpu_name,
        "is_low_spec": is_low_spec,
        "hardware_tier": hardware_tier,
        "is_laptop": is_laptop,
        "ac_plugged": ac_plugged,
        "is_high_perf_laptop": is_high_perf_laptop,
        "is_rtx_gpu": is_rtx_gpu,
        "is_rtx_40_plus": is_rtx_40_plus,
        "has_nvidia": has_nvidia,
        "has_igpu": has_igpu,
        "dgpu_only": dgpu_only,
        "form_factor_label": form_factor_label,
        "recommended_freq_cap": recommended_freq_cap,
        "recommended_freq_cap_gaming": recommended_freq_cap_gaming,
        "recommended_freq_cap_cool": recommended_freq_cap_cool,
        "recommended_hags": recommended_hags,
        "recommended_boost_dc": recommended_boost_dc,
        "recommended_max_dc": recommended_max_dc,
        "can_offload_igpu": can_offload_igpu,
    }


def _recommended_max_fps(refresh_hz: int) -> int:
    """Calculate optimal G-Sync/VRR FPS cap (3 FPS below active panel max Hz)."""
    if refresh_hz >= 75:
        return refresh_hz - 3
    if refresh_hz > 0:
        return refresh_hz
    return 162


def _build_fps_options(refresh_hz: int, rec_fps: int, current_val: int) -> list:
    """Build dynamic Max Frame Rate options tailored to the active display Hz."""
    base_values = {0, 60, 120, 144, 165, 240, rec_fps}
    if refresh_hz > 0:
        base_values.add(refresh_hz)
    if current_val >= 0:
        base_values.add(current_val)
    options = []
    for val in sorted(base_values):
        if val == 0:
            label = "Tắt (Không giới hạn - Khuyên dùng)"
        elif val == 60:
            label = "60 FPS (Siêu mát)"
        elif val == rec_fps:
            hz_lbl = refresh_hz or (rec_fps + 3)
            label = f"{val} FPS ({hz_lbl}Hz G-Sync)"
        else:
            label = f"{val} FPS"
        options.append({"value": val, "label": label})
    return options


def get_tuning_telemetry() -> dict:
    """Lightweight live GPU + display Hz payload for 2-second UI polling."""
    return {
        "telemetry": _get_nvidia_telemetry(),
        "display_hz": _get_display_refresh_hz(),
    }


_nvidia_smi_checked = False
_nvidia_smi_path = None
_nvidia_smi_lock = threading.Lock()

def _get_nvidia_telemetry() -> dict:
    global _nvidia_smi_checked, _nvidia_smi_path
    if not _nvidia_smi_checked:
        _nvidia_smi_path = shutil.which("nvidia-smi")
        _nvidia_smi_checked = True

    flags = subprocess.CREATE_NO_WINDOW if hasattr(subprocess, "CREATE_NO_WINDOW") else 0x08000000
    info = {
        "available": False,
        "name": "Không phát hiện NVIDIA GPU",
        "pstate": "-",
        "temp_c": None,
        "power_w": None,
        "clock_mhz": None,
        "mem_clock_mhz": None,
        "util_pct": None,
        "mem_used_mb": None,
    }
    if not _nvidia_smi_path:
        return info
    with _nvidia_smi_lock:
        try:
            res = subprocess.run(
                [
                    _nvidia_smi_path,
                    "--query-gpu=name,pstate,temperature.gpu,power.draw,clocks.gr,clocks.mem,utilization.gpu,memory.used",
                    "--format=csv,noheader,nounits",
                ],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="ignore",
                creationflags=flags,
                timeout=3,
            )
            if res.returncode == 0 and res.stdout.strip():
                parts = [p.strip() for p in res.stdout.strip().splitlines()[0].split(",")]
                if len(parts) >= 6:
                    def _num(s):
                        try:
                            return float(s) if "N/A" not in s else None
                        except ValueError:
                            return None

                    info.update({
                        "available": True,
                        "name": parts[0],
                        "pstate": parts[1],
                        "temp_c": _num(parts[2]),
                        "power_w": _num(parts[3]),
                        "clock_mhz": _num(parts[4]),
                        "mem_clock_mhz": _num(parts[5]),
                        "util_pct": _num(parts[6]) if len(parts) >= 7 else None,
                        "mem_used_mb": _num(parts[7]) if len(parts) >= 8 else None,
                    })
        except Exception:
            pass
    return info


_nvdrs_lock = threading.Lock()
_backup_lock = threading.Lock()


def _read_nvdrs_raw(sids: list) -> tuple:
    """Read current NVDRS DWORDs in one session. Returns (available_bool, dict_of_sid_to_entry)."""
    with _nvdrs_lock:
        try:
            with NvDrsClient() as drs:
                return True, {sid: drs.get_dword(sid) for sid in sids}
        except Exception:
            return False, {}


def _write_nvdrs_updates(updates: dict):
    """Apply {sid: value_or_none} via NVAPI DRS and save nvdrsdb."""
    with _nvdrs_lock:
        with NvDrsClient() as drs:
            for sid, val in updates.items():
                if val is None:
                    drs.delete_setting(sid)
                else:
                    drs.set_dword(sid, int(val))
            drs.save()


def _capture_nagle_backup() -> dict:
    import winreg
    nagle_backup = {}
    for iface in _get_active_tcpip_interfaces():
        entry = {}
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, f"{_TCPIP_IFACES_SUBKEY}\\{iface}", 0, winreg.KEY_READ) as sk:
                for vn in ("TcpAckFrequency", "TCPNoDelay"):
                    try:
                        val, _ = winreg.QueryValueEx(sk, vn)
                        entry[vn] = int(val)
                    except OSError:
                        entry[vn] = None
        except OSError:
            pass
        nagle_backup[iface] = entry
    return nagle_backup


def _ensure_tuning_backup():
    """Capture original system & NVIDIA settings once (and backfill missing v2 keys on upgrade)."""
    with _backup_lock:
        os.makedirs(CONFIG_DIR, exist_ok=True)
        if os.path.exists(TUNING_BACKUP_FILE):
            try:
                with open(TUNING_BACKUP_FILE, "r", encoding="utf-8") as f:
                    existing = json.load(f)
                if isinstance(existing, dict):
                    reg = existing.setdefault("registry", {})
                    v2_reg_defaults = {
                        "NetworkThrottlingIndex": _reg_read("mmcss_sys", "NetworkThrottlingIndex", None),
                        "SystemResponsiveness": _reg_read("mmcss_sys", "SystemResponsiveness", None),
                        "MmcssGpuPriority": _reg_read("mmcss_games", "GPU Priority", None),
                        "MmcssPriority": _reg_read("mmcss_games", "Priority", None),
                        "MmcssSchedulingCategory": _reg_read("mmcss_games", "Scheduling Category", None),
                        "MmcssSfioPriority": _reg_read("mmcss_games", "SFIO Priority", None),
                        "Win32PrioritySeparation": _reg_read("prio_ctrl", "Win32PrioritySeparation", None),
                        "DODownloadMode": _reg_read("delivery_opt", "DODownloadMode", None),
                        "OverlayTestMode": _reg_read("dwm", "OverlayTestMode", None),
                        "TdrDelay": _reg_read("gfx_drivers", "TdrDelay", None),
                    }
                    changed = False
                    for rk, rv in v2_reg_defaults.items():
                        if rk not in reg:
                            reg[rk] = rv
                            changed = True
                    if "nagle" not in existing:
                        existing["nagle"] = _capture_nagle_backup()
                        changed = True
                    if "netsh_tcp" not in existing:
                        existing["netsh_tcp"] = _query_netsh_tcp()
                        changed = True
                    pwr = existing.setdefault("power", {})
                    if "CPMINCORES" not in pwr or "WIFI_POWER" not in pwr:
                        cur_pwr = _query_powercfg_all()["values"]
                        for pk in ("CPMINCORES", "WIFI_POWER"):
                            if pk not in pwr and pk in cur_pwr:
                                pwr[pk] = cur_pwr[pk]
                                changed = True
                    if changed:
                        with open(TUNING_BACKUP_FILE, "w", encoding="utf-8") as f:
                            json.dump(existing, f, indent=2, ensure_ascii=False)
                return
            except Exception:
                pass

        power = _query_powercfg_all()["values"]
        nv_ok, nv_raw = _read_nvdrs_raw(list(_NVIDIA_PROFILE_KEYS.values()))
        apps = _discover_offload_apps()
        app_backup = {app["path"]: _reg_read("gpu_pref", app["path"], None) for app in apps}
        nagle_backup = _capture_nagle_backup()

        backup = {
            "timestamp": datetime.datetime.now().isoformat(),
            "power": power,
            "nvidia_available": nv_ok,
            "nvidia": {hex(sid): entry for sid, entry in nv_raw.items()},
            "nagle": nagle_backup,
            "netsh_tcp": _query_netsh_tcp(),
            "registry": {
                "HwSchMode": _reg_read("gfx_drivers", "HwSchMode", None),
                "AutoGameModeEnabled": _reg_read("game_bar", "AutoGameModeEnabled", None),
                "AllowAutoGameMode": _reg_read("game_bar", "AllowAutoGameMode", None),
                "GameDVR_Enabled": _reg_read("game_cfg", "GameDVR_Enabled", None),
                "AppCaptureEnabled": _reg_read("game_dvr", "AppCaptureEnabled", None),
                "DirectXUserGlobal": _reg_read("gpu_pref", "DirectXUserGlobalSettings", None),
                "EnableTransparency": _reg_read("personalize", "EnableTransparency", None),
                "UwpGlobalUserDisabled": _reg_read("uwp_bg", "GlobalUserDisabled", None),
                "EdgeBackgroundModeEnabled": _reg_read("edge_policy", "BackgroundModeEnabled", None),
                "EdgeStartupBoostEnabled": _reg_read("edge_policy", "StartupBoostEnabled", None),
                "ChromeBackgroundMode": _reg_read("chrome_policy", "BackgroundModeEnabled", None),
                "NetworkThrottlingIndex": _reg_read("mmcss_sys", "NetworkThrottlingIndex", None),
                "SystemResponsiveness": _reg_read("mmcss_sys", "SystemResponsiveness", None),
                "MmcssGpuPriority": _reg_read("mmcss_games", "GPU Priority", None),
                "MmcssPriority": _reg_read("mmcss_games", "Priority", None),
                "MmcssSchedulingCategory": _reg_read("mmcss_games", "Scheduling Category", None),
                "MmcssSfioPriority": _reg_read("mmcss_games", "SFIO Priority", None),
                "Win32PrioritySeparation": _reg_read("prio_ctrl", "Win32PrioritySeparation", None),
                "DODownloadMode": _reg_read("delivery_opt", "DODownloadMode", None),
                "OverlayTestMode": _reg_read("dwm", "OverlayTestMode", None),
                "TdrDelay": _reg_read("gfx_drivers", "TdrDelay", None),
                "AppGpuPreferences": app_backup,
            },
        }
        with open(TUNING_BACKUP_FILE, "w", encoding="utf-8") as f:
            json.dump(backup, f, indent=2, ensure_ascii=False)


def _apply_setting_action(setting_id: str, value) -> dict:
    """Execute one setting update and return metadata about whether reboot/admin is required."""
    requires_reboot = False

    # NVIDIA Global Profile settings
    if setting_id in ("nv_max_fps", "nv_bg_fps"):
        iv = int(value)
        _write_nvdrs_updates({_NVIDIA_PROFILE_KEYS[setting_id]: iv if iv > 0 else None})
    elif setting_id in ("nv_power_mode", "nv_tex_quality", "nv_vsync"):
        _write_nvdrs_updates({_NVIDIA_PROFILE_KEYS[setting_id]: int(value)})
    elif setting_id == "nv_optimus":
        if bool(value):
            _write_nvdrs_updates({0x10F9DC80: 1, 0x10F9DC81: 1})
        else:
            # Remove global dGPU override so NVIDIA reverts to Auto-select (allows Advanced Optimus MUX switchback)
            _write_nvdrs_updates({0x10F9DC80: None, 0x10F9DC81: None})
    elif setting_id == "nv_low_latency":
        _write_nvdrs_updates({0x007BA09E: 1 if bool(value) else None})
    elif setting_id == "nv_tex_opt":
        val = 1 if bool(value) else 0
        _write_nvdrs_updates({0x00E73211: val, 0x002ECAF2: val})
    elif setting_id == "nv_refresh_rate":
        _write_nvdrs_updates({0x0064B541: 1 if bool(value) else 0})
    elif setting_id == "nv_shader_cache":
        iv = int(value)
        _write_nvdrs_updates({0x00AC8497: iv if iv > 0 else None})

    # CPU, PCIe & Intel iGPU Power Plan
    elif setting_id == "cpu_boost_ac":
        _set_powercfg_pair("PERFBOOSTMODE", ac=int(value))
    elif setting_id == "cpu_freq_cap":
        mhz = max(0, int(value))
        _set_powercfg_pair("PROCFREQMAX", ac=mhz, dc=mhz)
        _set_powercfg_pair("PROCFREQMAX1", ac=mhz, dc=mhz)
    elif setting_id == "cpu_boost_dc":
        _set_powercfg_pair("PERFBOOSTMODE", dc=(0 if bool(value) else 4))
    elif setting_id == "cpu_max_dc":
        _set_powercfg_pair("PROCTHROTTLEMAX", dc=int(value))
    elif setting_id == "cpu_core_parking":
        _set_powercfg_pair("CPMINCORES", ac=(100 if bool(value) else 5))
    elif setting_id == "pcie_aspm":
        if bool(value):
            _set_powercfg_pair("ASPM", ac=0, dc=2)
        else:
            _set_powercfg_pair("ASPM", ac=1, dc=1)
    elif setting_id == "intel_igpu_power":
        if bool(value):
            _set_powercfg_pair("INTEL_GFX", ac=2, dc=0)
        else:
            _set_powercfg_pair("INTEL_GFX", ac=1, dc=1)

    # Windows Gaming & Background Efficiency
    elif setting_id == "win_hags":
        _reg_write_dword("gfx_drivers", "HwSchMode", 2 if bool(value) else 1)
        requires_reboot = True
    elif setting_id == "win_mpo_off":
        if bool(value):
            _reg_write_dword("dwm", "OverlayTestMode", 5)
        else:
            _reg_delete_value("dwm", "OverlayTestMode")
        requires_reboot = True
    elif setting_id == "win_tdr_delay":
        if bool(value):
            _reg_write_dword("gfx_drivers", "TdrDelay", 8)
        else:
            _reg_delete_value("gfx_drivers", "TdrDelay")
        requires_reboot = True
    elif setting_id == "win_gamemode":
        on = 1 if bool(value) else 0
        _reg_write_dword("game_bar", "AutoGameModeEnabled", on)
        _reg_write_dword("game_bar", "AllowAutoGameMode", on)
    elif setting_id == "win_gamedvr":
        off = 0 if bool(value) else 1
        _reg_write_dword("game_cfg", "GameDVR_Enabled", off)
        _reg_write_dword("game_dvr", "AppCaptureEnabled", off)
    elif setting_id == "win_vrr":
        existing = _reg_read("gpu_pref", "DirectXUserGlobalSettings", "")
        _reg_write_str("gpu_pref", "DirectXUserGlobalSettings", _merge_dx_global_settings(existing, bool(value)))
    elif setting_id == "win_transparency":
        _reg_write_dword("personalize", "EnableTransparency", 0 if bool(value) else 1)
    elif setting_id == "win_uwp_bg":
        _reg_write_dword("uwp_bg", "GlobalUserDisabled", 1 if bool(value) else 0)
    elif setting_id == "browser_bg_off":
        val = 0 if bool(value) else 1
        _reg_write_dword("edge_policy", "BackgroundModeEnabled", val)
        _reg_write_dword("edge_policy", "StartupBoostEnabled", val)
        _reg_write_dword("chrome_policy", "BackgroundModeEnabled", val)
    elif setting_id == "win_mmcss_games":
        if bool(value):
            _reg_write_dword("mmcss_games", "GPU Priority", 8)
            _reg_write_dword("mmcss_games", "Priority", 6)
            _reg_write_str("mmcss_games", "Scheduling Category", "High")
            _reg_write_str("mmcss_games", "SFIO Priority", "High")
        else:
            _reg_write_dword("mmcss_games", "GPU Priority", 2)
            _reg_write_dword("mmcss_games", "Priority", 2)
            _reg_write_str("mmcss_games", "Scheduling Category", "Medium")
            _reg_write_str("mmcss_games", "SFIO Priority", "Normal")
    elif setting_id == "win_priority_sep":
        _reg_write_dword("prio_ctrl", "Win32PrioritySeparation", 0x26 if bool(value) else 2)

    # Network & Low-Latency Gaming
    elif setting_id == "net_throttling":
        if bool(value):
            _reg_write_dword("mmcss_sys", "NetworkThrottlingIndex", 0xFFFFFFFF)
            _reg_write_dword("mmcss_sys", "SystemResponsiveness", 10)
        else:
            _reg_write_dword("mmcss_sys", "NetworkThrottlingIndex", 10)
            _reg_write_dword("mmcss_sys", "SystemResponsiveness", 20)
    elif setting_id == "net_nagle":
        ifaces = _get_active_tcpip_interfaces()
        if not ifaces:
            raise RuntimeError("Không tìm thấy card mạng đang hoạt động.")
        _set_nagle_disabled(ifaces, bool(value))
    elif setting_id == "net_tcp_stack":
        _apply_netsh_tcp_optimal(bool(value))
    elif setting_id == "net_wifi_power":
        _set_powercfg_pair("WIFI_POWER", ac=(0 if bool(value) else 2))
    elif setting_id == "net_delivery_opt":
        if bool(value):
            _reg_write_dword("delivery_opt", "DODownloadMode", 0)
        else:
            _reg_delete_value("delivery_opt", "DODownloadMode")
    else:
        raise ValueError(f"Unknown tuning setting: {setting_id}")

    return {"requires_reboot": requires_reboot}


def get_system_tuning_status(ai_profile: str = None) -> dict:
    """Inspect live NVIDIA telemetry, power plan, Windows registry states, network stack, and iGPU app routing."""
    resolved_profile = _resolve_ai_profile(ai_profile)
    admin = is_admin()
    display_mux = _get_display_mux_info()
    refresh_hz = _get_display_refresh_hz()
    rec_fps = _recommended_max_fps(refresh_hz)

    with ThreadPoolExecutor(max_workers=5) as pool:
        f_tele = pool.submit(_get_nvidia_telemetry)
        f_pwr = pool.submit(_query_powercfg_all)
        f_nv = pool.submit(_read_nvdrs_raw, list(_NVIDIA_PROFILE_KEYS.values()))
        f_apps = pool.submit(_discover_offload_apps)
        f_tcp = pool.submit(_query_netsh_tcp)
        telemetry = f_tele.result()
        pwr = f_pwr.result()
        nv_ok, nv_raw = f_nv.result()
        discovered_apps = f_apps.result()
        netsh_tcp = f_tcp.result()

    hw = _get_hardware_profile(telemetry, display_mux)
    pvals = pwr["values"]

    def _nv_val(sid: int, default: int = 0) -> int:
        entry = nv_raw.get(sid)
        return int(entry["value"]) if entry is not None else default

    hz_label = f"{refresh_hz}Hz" if refresh_hz else "tối đa"
    dgpu_label = telemetry["name"] if telemetry.get("available") else "card đồ họa rời"

    if resolved_profile == "gaming":
        rec_freq_cap = hw.get("recommended_freq_cap_gaming", 0)
    elif resolved_profile == "cool_low_spec":
        rec_freq_cap = hw.get("recommended_freq_cap_cool", 0)
    else:
        rec_freq_cap = hw.get("recommended_freq_cap", 0)

    rec_low_latency = (resolved_profile == "gaming") and bool(hw["has_nvidia"])
    rec_hags = (
        bool(hw.get("is_rtx_gpu"))
        if resolved_profile == "gaming"
        else (bool(hw["recommended_hags"]) and (resolved_profile != "cool_low_spec"))
    )
    rec_core_parking = (resolved_profile != "cool_low_spec")
    rec_boost_dc = (
        True if resolved_profile == "cool_low_spec"
        else (False if resolved_profile == "gaming" else hw["recommended_boost_dc"])
    )

    try:
        sys_drive = os.environ.get("SystemDrive", "C:") + "\\"
        c_free_ok = shutil.disk_usage(sys_drive).free >= 25 * (1024**3)
    except OSError:
        c_free_ok = False
    cur_shader_cache = _nv_val(0x00AC8497, -1)
    rec_shader_cache = 10240 if (resolved_profile != "cool_low_spec" and c_free_ok) else -1
    shader_cache_optimal = nv_ok and (
        cur_shader_cache in (10240, 0xFFFFFFFF)
        if rec_shader_cache == 10240
        else cur_shader_cache in (-1, 10240, 0xFFFFFFFF)
    )

    dx_global = str(_reg_read("gpu_pref", "DirectXUserGlobalSettings", "") or "")
    vrr_is_on = ("VRROptimizeEnable=1" in dx_global or "SwapEffectUpgradeEnable=1" in dx_global)
    hags_val = _reg_read("gfx_drivers", "HwSchMode", 1)
    mpo_val = _reg_read("dwm", "OverlayTestMode", None)
    tdr_val = _reg_read("gfx_drivers", "TdrDelay", None)
    tdr_is_on = (tdr_val is not None and int(tdr_val) >= 8)
    rec_tdr = (resolved_profile != "cool_low_spec")
    game_mode_val = _reg_read("game_bar", "AutoGameModeEnabled", 0)
    dvr_cfg = _reg_read("game_cfg", "GameDVR_Enabled", 1)
    dvr_cap = _reg_read("game_dvr", "AppCaptureEnabled", 1)
    uwp_bg_val = _reg_read("uwp_bg", "GlobalUserDisabled", 0)
    edge_bg = _reg_read("edge_policy", "BackgroundModeEnabled", 1)
    edge_boost = _reg_read("edge_policy", "StartupBoostEnabled", 1)
    chrome_bg = _reg_read("chrome_policy", "BackgroundModeEnabled", 1)

    mmcss_gpu = _reg_read("mmcss_games", "GPU Priority", None)
    mmcss_prio = _reg_read("mmcss_games", "Priority", None)
    mmcss_sched = str(_reg_read("mmcss_games", "Scheduling Category", "") or "")
    mmcss_sfio = str(_reg_read("mmcss_games", "SFIO Priority", "") or "")
    mmcss_optimal = (
        mmcss_gpu == 8
        and mmcss_prio == 6
        and mmcss_sched.lower() == "high"
        and mmcss_sfio.lower() == "high"
    )

    net_throt_val = _reg_read("mmcss_sys", "NetworkThrottlingIndex", 10)
    sys_resp_val = _reg_read("mmcss_sys", "SystemResponsiveness", 20)
    net_throt_optimal = (net_throt_val == 0xFFFFFFFF and sys_resp_val == 10)
    tcp_stack_optimal = (
        netsh_tcp.get("autotuninglevel") == "normal"
        and netsh_tcp.get("rss") == "enabled"
        and netsh_tcp.get("ecncapability") == "disabled"
    )
    do_mode_val = _reg_read("delivery_opt", "DODownloadMode", None)

    p_boost_ac = pvals["PERFBOOSTMODE"]["ac"]
    p_boost_dc = pvals["PERFBOOSTMODE"]["dc"]
    p_freq_cap = pvals["PROCFREQMAX1"]["ac"] if pvals["PROCFREQMAX1"]["ac"] is not None else pvals["PROCFREQMAX"]["ac"]
    p_core_parking_ac = pvals["CPMINCORES"]["ac"]
    p_aspm = pvals["ASPM"]
    p_wifi_ac = pvals["WIFI_POWER"]["ac"]

    if resolved_profile == "gaming" and rec_freq_cap > 0:
        freq_cap_desc = (
            f"Chế độ Gaming ổn định nhiệt ({rec_freq_cap} MHz) cho {hw['form_factor_label']} ({hw['cpu_vendor']} {hw['logical_cores']} luồng): "
            f"giữ ~98–99% FPS & 1% Low mượt mà nhưng cắt đỉnh áp 1.40V để CPU ổn định 78–83°C, tránh tụt xung (thermal throttling)."
        )
        freq_cap_optimal = (p_freq_cap is not None and p_freq_cap > 0 and abs(p_freq_cap - rec_freq_cap) <= 200)
    elif rec_freq_cap > 0:
        freq_cap_desc = (
            f"Điểm ngọt AI ({rec_freq_cap} MHz) tính theo base clock cho {hw['form_factor_label']} ({hw['cpu_vendor']} {hw['logical_cores']} luồng): "
            f"giữ 100% tốc độ đa nhân & FPS nhưng cắt đỉnh áp 1.40V gây nóng 97°C và Thermal Throttling."
        )
        freq_cap_optimal = (p_freq_cap is not None and p_freq_cap > 0 and abs(p_freq_cap - rec_freq_cap) <= 200)
    else:
        freq_cap_desc = (
            f"Với {hw['form_factor_label']} ({hw['cpu_vendor']} {hw['logical_cores']} luồng), AI khuyến nghị Không giới hạn (0 MHz) "
            f"để CPU bung tối đa xung nhịp."
        )
        freq_cap_optimal = (p_freq_cap == 0)

    base_freq_choices = [3500, 3800, 4000, 4200]
    if rec_freq_cap > 0 and rec_freq_cap not in base_freq_choices:
        base_freq_choices.append(rec_freq_cap)
    if p_freq_cap and p_freq_cap > 0 and p_freq_cap not in base_freq_choices:
        base_freq_choices.append(p_freq_cap)
    base_freq_choices = sorted(set(base_freq_choices))

    freq_cap_options = [
        {
            "value": 0,
            "label": "Không giới hạn (Bung max Turbo" + (" - AI Khuyên dùng)" if rec_freq_cap == 0 else " - Dễ vọt 97°C)"),
        }
    ]
    for mhz in base_freq_choices:
        ghz = mhz / 1000.0
        if rec_freq_cap == mhz:
            tag = " - Điểm ngọt AI Khuyên dùng"
        elif mhz <= 3500:
            tag = " - Siêu mát 65–72°C"
        elif mhz == 4000:
            tag = " - Hiệu năng cao"
        else:
            tag = ""
        freq_cap_options.append({"value": mhz, "label": f"{mhz} MHz ({ghz:.1f} GHz{tag})"})

    settings = [
        # Group: nvidia (core only — dropped driver-default/placebo tweaks)
        {
            "id": "nv_power_mode", "group": "nvidia", "type": "select", "requires_admin": True, "available": nv_ok,
            "label": "Chế độ nguồn NVIDIA (Power Management)",
            "desc": f"Normal giúp {dgpu_label} giảm điện áp nghỉ (~38°C) khi lướt web và tự bung max hiệu năng khi mở game.",
            "current": _nv_val(0x1057EB71, 5), "optimal": 5,
            "is_optimal": nv_ok and _nv_val(0x1057EB71, 5) == 5,
            "options": [
                {"value": 5, "label": "Normal (Khuyên dùng - Mát & Mượt)"},
                {"value": 1, "label": "Prefer Max Perf (Luôn giữ xung cao)"},
                {"value": 0, "label": "Optimal Power"},
            ],
        },
        {
            "id": "nv_optimus", "group": "nvidia", "type": "toggle", "requires_admin": True, "available": bool(nv_ok and hw["has_igpu"]),
            "label": "Ép toàn bộ ứng dụng chạy Card rời NVIDIA (Global Force dGPU)",
            "desc": f"Nên TẮT (Auto-select) trên laptop có MUX / Advanced Optimus để tự chuyển về {display_mux['igpu_short']} sau khi thoát game (các game đã được khóa riêng sang {dgpu_label} bằng GpuPreference=2).",
            "current": _nv_val(0x10F9DC80, 0) == 1 and _nv_val(0x10F9DC81, 0) == 1,
            "optimal": False,
            "is_optimal": nv_ok and not (_nv_val(0x10F9DC80, 0) == 1 and _nv_val(0x10F9DC81, 0) == 1),
        },
        {
            "id": "nv_low_latency", "group": "nvidia", "type": "toggle", "requires_admin": True, "available": nv_ok,
            "label": "NVIDIA Low Latency Mode (Giảm độ trễ chuột/phím)",
            "desc": (
                "Chế độ Gaming: Bật Low Latency Mode giúp giảm hàng đợi render xuống mức tối thiểu cho game FPS/Esports."
                if rec_low_latency
                else "Tắt để giữ hàng đợi frame tiêu chuẩn, giảm tải đồng bộ cho CPU giúp hạ nhiệt khi chơi FPS cao."
            ),
            "current": _nv_val(0x007BA09E, 0) == 1, "optimal": rec_low_latency,
            "is_optimal": nv_ok and ((_nv_val(0x007BA09E, 0) == 1) if rec_low_latency else (_nv_val(0x007BA09E, 0) == 0)),
        },
        {
            "id": "nv_refresh_rate", "group": "nvidia", "type": "toggle", "requires_admin": True, "available": nv_ok,
            "label": "Tần số quét ưu tiên cao nhất (Highest Available)",
            "desc": f"Đảm bảo game luôn chạy đúng tần số quét tối đa của màn hình ({hz_label}).",
            "current": _nv_val(0x0064B541, 0) == 1, "optimal": True,
            "is_optimal": nv_ok and _nv_val(0x0064B541, 0) == 1,
        },
        {
            "id": "nv_shader_cache", "group": "nvidia", "type": "select", "requires_admin": True, "available": nv_ok,
            "label": "Dung lượng Shader Cache NVIDIA (Giảm khựng biên dịch)",
            "desc": "Tăng lên 10 GB giúp lưu đủ shader cho game nặng/thế giới mở (GTA VI, UE5), giảm mạnh khựng (stutter) khi vào khu vực mới.",
            "current": cur_shader_cache, "optimal": rec_shader_cache,
            "is_optimal": shader_cache_optimal,
            "options": [
                {"value": -1, "label": "Mặc định Driver (4 GB)"},
                {"value": 10240, "label": "10 GB (Khuyên dùng - Giảm khựng shader game nặng/GTA VI)"},
                {"value": 4294967295, "label": "Không giới hạn (Unlimited - SSD dung lượng lớn)"},
            ],
        },

        # Group: power
        {
            "id": "cpu_boost_ac", "group": "power", "type": "select", "requires_admin": True, "available": p_boost_ac is not None,
            "label": "CPU Turbo Boost khi cắm sạc (AC)",
            "desc": "Efficient Aggressive giữ đúng chuẩn Speed Shift gốc: bung 100% xung nhịp khi cần, không khóa hay giới hạn CPU.",
            "current": p_boost_ac if p_boost_ac is not None else 4, "optimal": 4,
            "is_optimal": p_boost_ac == 4,
            "options": [
                {"value": 0, "label": "Disabled (Siêu mát, không Boost)"},
                {"value": 2, "label": "Aggressive"},
                {"value": 3, "label": "Efficient Enabled"},
                {"value": 4, "label": "Efficient Aggressive (Khuyên dùng - Không giới hạn)"},
            ],
        },
        {
            "id": "cpu_freq_cap", "group": "power", "type": "select", "requires_admin": True, "available": p_freq_cap is not None,
            "label": "Trần xung nhịp Turbo CPU (P-Core & E-Core Max MHz)",
            "desc": freq_cap_desc,
            "current": p_freq_cap if p_freq_cap is not None else 0, "optimal": rec_freq_cap,
            "is_optimal": freq_cap_optimal,
            "options": freq_cap_options,
        },
        {
            "id": "cpu_boost_dc", "group": "power", "type": "toggle", "requires_admin": True, "available": bool(hw["is_laptop"] and p_boost_dc is not None),
            "label": "Tắt CPU Turbo Boost khi dùng Pin (DC)",
            "desc": (
                f"Với chế độ hiện tại trên {hw['form_factor_label']}, AI khuyên BẬT để tắt Turbo Boost khi dùng Pin giúp mát máy và tăng thời lượng pin."
                if rec_boost_dc
                else "Giữ Turbo Boost hoạt động bình thường cả khi dùng Pin để không bị sụt hiệu năng."
            ),
            "current": p_boost_dc == 0, "optimal": rec_boost_dc,
            "is_optimal": (p_boost_dc == 0) if rec_boost_dc else (p_boost_dc is not None and p_boost_dc != 0),
        },
        {
            "id": "cpu_core_parking", "group": "power", "type": "toggle", "requires_admin": True, "available": p_core_parking_ac is not None,
            "label": "Tắt ngủ đông nhân CPU khi cắm sạc (Disable Core Parking AC)",
            "desc": (
                "Giữ 100% số nhân CPU luôn sẵn sàng khi cắm sạc để giảm khựng khung hình (1% Low FPS) và tối ưu phản hồi tức thì."
                if rec_core_parking
                else "Chế độ Siêu Mát / Máy yếu: Cho phép nhân CPU nhàn rỗi đi ngủ để giảm điện năng tiêu thụ và nhiệt độ nền."
            ),
            "current": p_core_parking_ac == 100, "optimal": rec_core_parking,
            "is_optimal": (p_core_parking_ac == 100) if rec_core_parking else (p_core_parking_ac is not None and p_core_parking_ac < 100),
        },
        {
            "id": "pcie_aspm", "group": "power", "type": "toggle", "requires_admin": True, "available": p_aspm["ac"] is not None,
            "label": "PCIe Link State Power Management (AC Off / Pin Max Savings)",
            "desc": f"Tắt ASPM khi cắm sạc để SSD NVMe & {dgpu_label} đạt băng thông tối đa; bật Max Power Savings khi dùng pin.",
            "current": (p_aspm["ac"] == 0 and p_aspm["dc"] == 2) if hw["is_laptop"] else (p_aspm["ac"] == 0),
            "optimal": True,
            "is_optimal": (p_aspm["ac"] == 0 and p_aspm["dc"] == 2) if hw["is_laptop"] else (p_aspm["ac"] == 0),
        },

        # Group: windows
        {
            "id": "win_hags", "group": "windows", "type": "toggle", "requires_admin": True, "available": True, "requires_reboot": True,
            "label": "Hardware-Accelerated GPU Scheduling (HAGS)",
            "desc": (
                f"Chế độ Gaming với {dgpu_label}: AI khuyên BẬT HAGS để mở khóa DX12 Hardware Flip Queue & DLSS Frame Generation (cần cho game nặng như GTA VI, Cyberpunk, UE5; cần Restart)."
                if rec_hags
                else f"Với {dgpu_label} ({hw['form_factor_label']}), AI khuyên TẮT HAGS giúp card rời hạ xung nghỉ sâu hơn (tránh kẹt P0) và mát máy khi làm việc thường (cần Restart nếu thay đổi)."
            ),
            "current": hags_val == 2, "optimal": rec_hags,
            "is_optimal": (hags_val == 2) if rec_hags else (hags_val != 2),
        },
        {
            "id": "win_gamemode", "group": "windows", "type": "toggle", "requires_admin": False, "available": True,
            "label": "Windows Game Mode",
            "desc": "BẬT Windows Game Mode giúp kích hoạt bộ lập lịch nhân cho AMD Ryzen X3D & Intel Hybrid, chặn Windows Update chạy ngầm và ổn định 1% Low FPS.",
            "current": game_mode_val == 1, "optimal": True,
            "is_optimal": game_mode_val == 1,
        },
        {
            "id": "win_gamedvr", "group": "windows", "type": "toggle", "requires_admin": False, "available": True,
            "label": "Tắt quay màn hình nền Xbox Game DVR",
            "desc": "Ngăn Windows ghi hình ngầm giúp giảm giật khựng (stutter) và giải phóng bộ nhớ đệm GPU.",
            "current": dvr_cfg == 0 and dvr_cap == 0, "optimal": True,
            "is_optimal": dvr_cfg == 0 and dvr_cap == 0,
        },
        {
            "id": "win_vrr", "group": "windows", "type": "toggle", "requires_admin": False, "available": vrr_is_on,
            "label": "DirectX Windowed VRR & Flip Optimization",
            "desc": "Phát hiện đang BẬT — khuyên TẮT ngay để tránh xung đột DXGI/MUX gây không bật được Exclusive Fullscreen hoặc treo game DX11 (VALORANT, GTA V).",
            "current": vrr_is_on,
            "optimal": False,
            "is_optimal": not vrr_is_on,
        },
        {
            "id": "win_mpo_off", "group": "windows", "type": "toggle", "requires_admin": True, "available": bool(hw["has_nvidia"]), "requires_reboot": True,
            "label": "Tắt Windows MPO (Chống khựng GPU-Only & màn hình tần số quét cao)",
            "desc": "Đặt OverlayTestMode=5 giúp loại bỏ hiện tượng khựng khung hình (micro-stutter) khi chạy chế độ NVIDIA GPU Only hoặc màn hình 120Hz–240Hz có app nền/Discord (cần Restart).",
            "current": mpo_val == 5, "optimal": True,
            "is_optimal": mpo_val == 5,
        },
        {
            "id": "win_tdr_delay", "group": "windows", "type": "toggle", "requires_admin": True, "available": bool(hw["has_nvidia"] or hw.get("gpu_vendor") == "AMD"), "requires_reboot": True,
            "label": "Tăng ngưỡng chống văng GPU khi nạp Shader nặng (TdrDelay 8s)",
            "desc": "Tăng thời gian chờ driver GPU từ 2s lên 8s giúp game nặng DX12/Port (GTA VI, Unreal Engine 5) không bị crash DXGI_ERROR_DEVICE_HUNG khi biên dịch shader lớn (cần Restart).",
            "current": tdr_is_on, "optimal": rec_tdr,
            "is_optimal": tdr_is_on if rec_tdr else True,
        },
        {
            "id": "win_uwp_bg", "group": "windows", "type": "toggle", "requires_admin": False, "available": True,
            "label": "Tắt ứng dụng Windows Store (UWP) chạy ngầm",
            "desc": "Ngăn các app nền Windows tự đánh thức CPU và tốn RAM vô ích.",
            "current": uwp_bg_val == 1, "optimal": True,
            "is_optimal": uwp_bg_val == 1,
        },
        {
            "id": "browser_bg_off", "group": "windows", "type": "toggle", "requires_admin": True, "available": True,
            "label": "Tắt Edge Startup Boost & Chrome/Edge chạy ngầm",
            "desc": "Đóng trình duyệt sẽ giải phóng sạch tiến trình nền thay vì giữ nguyên dưới khay hệ thống.",
            "current": edge_bg == 0 and edge_boost == 0 and chrome_bg == 0, "optimal": True,
            "is_optimal": edge_bg == 0 and edge_boost == 0 and chrome_bg == 0,
        },
        {
            "id": "win_mmcss_games", "group": "windows", "type": "toggle", "requires_admin": True, "available": True,
            "label": "Ưu tiên lập lịch CPU/GPU cho Game (MMCSS Games High)",
            "desc": "Đặt GPU Priority=8, Priority=6 và Scheduling Category=High giúp tiến trình game được ưu tiên xử lý trước các tác vụ nền.",
            "current": mmcss_optimal, "optimal": True,
            "is_optimal": mmcss_optimal,
        },

        # Group: network
        {
            "id": "net_throttling", "group": "network", "type": "toggle", "requires_admin": True, "available": True,
            "label": "Tắt giới hạn băng thông đa phương tiện Windows (Network Throttling)",
            "desc": "Đặt NetworkThrottlingIndex=0xFFFFFFFF và SystemResponsiveness=10 để Windows không bóp gói tin game khi đang tải hoặc nghe nhạc.",
            "current": net_throt_optimal, "optimal": True,
            "is_optimal": net_throt_optimal,
        },
        {
            "id": "net_tcp_stack", "group": "network", "type": "toggle", "requires_admin": True, "available": bool(netsh_tcp.get("available")),
            "label": "Tối ưu Windows TCP Stack (AutoTuning Normal, RSS On, ECN Off)",
            "desc": "Bật Receive-Side Scaling đa nhân, giữ AutoTuning Normal và tắt ECN gây nghẽn ở một số router gia đình.",
            "current": tcp_stack_optimal, "optimal": True,
            "is_optimal": bool(netsh_tcp.get("available")) and tcp_stack_optimal,
        },
        {
            "id": "net_wifi_power", "group": "network", "type": "toggle", "requires_admin": True, "available": p_wifi_ac is not None,
            "label": "Chống nhảy Ping Wi-Fi khi cắm sạc (Wi-Fi Power Saving AC Off)",
            "desc": "Đặt bộ thu phát Wi-Fi ở chế độ Maximum Performance khi cắm sạc để tránh spike ping đột ngột.",
            "current": p_wifi_ac == 0, "optimal": True,
            "is_optimal": p_wifi_ac == 0,
        },
        {
            "id": "net_delivery_opt", "group": "network", "type": "toggle", "requires_admin": True, "available": True,
            "label": "Tắt chia sẻ băng thông P2P Windows Update (Delivery Optimization)",
            "desc": "Ngăn Windows tự động dùng băng thông mạng để upload bản cập nhật cho máy khác, giữ đường truyền ổn định khi chơi game.",
            "current": do_mode_val == 0, "optimal": True,
            "is_optimal": do_mode_val == 0,
        },
    ]

    apps = discovered_apps if hw["can_offload_igpu"] else []
    available_settings = [s for s in settings if s["available"]]
    optimal_count = sum(1 for s in available_settings if s["is_optimal"])
    total_count = len(available_settings)
    score_pct = int(round((optimal_count / total_count) * 100)) if total_count else 100

    return {
        "ai_profile": resolved_profile,
        "is_admin": admin,
        "has_backup": os.path.exists(TUNING_BACKUP_FILE),
        "auto_mux": mux_daemon.get_status(),
        "hardware_profile": hw,
        "power_scheme": pwr["scheme_name"],
        "display_hz": refresh_hz,
        "display_mux": display_mux,
        "telemetry": telemetry,
        "groups": _TUNING_GROUPS,
        "settings": settings,
        "offload_apps": apps,
        "summary": {
            "optimal_count": optimal_count,
            "total_count": total_count,
            "score_pct": score_pct,
            "offload_enabled_count": sum(1 for a in apps if a["is_igpu"]),
            "offload_total_count": len(apps),
        },
    }


def apply_system_tuning_setting(setting_id: str, value) -> dict:
    """Apply a single performance/GPU setting change after backing up original defaults."""
    try:
        _ensure_tuning_backup()
        meta = _apply_setting_action(setting_id, value)
        msg = "Đã cập nhật thiết lập."
        if meta.get("requires_reboot"):
            msg = "Đã cập nhật! Khởi động lại máy (Restart) để HAGS có hiệu lực."
        return {
            "success": True,
            "message": msg,
            "requires_reboot": meta.get("requires_reboot", False),
            "status": get_system_tuning_status(),
        }
    except PermissionError:
        return {"success": False, "need_admin": True, "error": "Thiết lập này yêu cầu quyền Administrator."}
    except Exception as e:
        err_str = str(e)
        need_adm = "access is denied" in err_str.lower() or "privilege" in err_str.lower() or not is_admin()
        return {"success": False, "need_admin": need_adm, "error": err_str}


def toggle_igpu_offload_app(exe_path: str, enabled: bool) -> dict:
    """Toggle Windows UserGpuPreferences iGPU Power Saving (GpuPreference=1) for a specific app."""
    if not exe_path:
        return {"success": False, "error": "Thiếu đường dẫn ứng dụng."}
    try:
        _ensure_tuning_backup()
        igpu_short = _get_display_mux_info().get("igpu_short", "iGPU")
        if enabled:
            _reg_write_str("gpu_pref", exe_path, "GpuPreference=1;")
        else:
            _reg_delete_value("gpu_pref", exe_path)
        return {
            "success": True,
            "message": f"Đã {'ép dùng ' + igpu_short if enabled else 'trả về mặc định GPU'} cho {os.path.basename(exe_path)}.",
            "status": get_system_tuning_status(),
        }
    except Exception as e:
        return {"success": False, "error": str(e)}


def apply_optimal_tuning_profile(ai_profile: str = None) -> dict:
    """Apply all dynamic hardware-adaptive AI optimizations in one click."""
    return apply_ai_recommendations(ai_profile=ai_profile)


def _scan_game_gpu_findings(dgpu_label: str, display_mux: dict) -> list:
    """Detect installed or configured games not locked to High-Performance dGPU (or forced onto iGPU)."""
    if not display_mux.get("has_nvidia"):
        return []
    import winreg
    existing_prefs = {}
    try:
        _, subkey = _REG_PATHS["gpu_pref"]
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, subkey, 0, winreg.KEY_READ) as key:
            idx = 0
            while True:
                try:
                    name, val, _ = winreg.EnumValue(key, idx)
                    idx += 1
                    if name.lower().endswith(".exe"):
                        existing_prefs[os.path.normcase(os.path.abspath(name))] = (name, str(val))
                except OSError:
                    break
    except OSError:
        pass

    findings = []
    seen = set()

    # 1. Any non-safe-list executable forced to iGPU (GpuPreference=1)
    for norm_p, (orig_p, pref_val) in existing_prefs.items():
        exe_base = os.path.basename(orig_p).lower()
        if exe_base not in _SAFE_IGPU_OFFLOAD_EXES and "gpupreference=1" in pref_val.lower() and os.path.isfile(orig_p):
            seen.add(norm_p)
            findings.append({
                "id": f"game_gpu:{orig_p}",
                "action_type": "game_gpu",
                "exe_path": orig_p,
                "severity": "high",
                "category": "Phân luồng GPU Game",
                "title": f"Game {os.path.basename(orig_p)} đang bị ép chạy iGPU",
                "current_label": "Đang chạy iGPU (Gây nóng CPU)",
                "recommended_label": f"Ưu tiên {dgpu_label} (High Performance)",
                "reason": "Game đang bị gán GpuPreference=1 (iGPU tích hợp trên CPU). Chuyển sang card rời giúp hạ nhiệt CPU và tăng tối đa FPS.",
                "requires_admin": False,
            })

    # 2. Games tracked by Windows GameConfigStore not yet set to High Performance (GpuPreference=2)
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"System\GameConfigStore\Children", 0, winreg.KEY_READ) as root_key:
            idx = 0
            while True:
                try:
                    sub = winreg.EnumKey(root_key, idx)
                    idx += 1
                    with winreg.OpenKey(root_key, sub, 0, winreg.KEY_READ) as sk:
                        try:
                            exe_path, _ = winreg.QueryValueEx(sk, "MatchedExeFullPath")
                        except OSError:
                            continue
                    if not exe_path:
                        continue
                    exe_str = str(exe_path).strip()
                    exe_base = os.path.basename(exe_str).lower()
                    norm_p = os.path.normcase(os.path.abspath(exe_str))
                    if (
                        exe_base.endswith(".exe")
                        and exe_base not in _SAFE_IGPU_OFFLOAD_EXES
                        and norm_p not in seen
                        and os.path.isfile(exe_str)
                    ):
                        pref_val = existing_prefs.get(norm_p, (exe_str, ""))[1]
                        if "gpupreference=2" not in pref_val.lower():
                            seen.add(norm_p)
                            is_igpu = "gpupreference=1" in pref_val.lower()
                            findings.append({
                                "id": f"game_gpu:{exe_str}",
                                "action_type": "game_gpu",
                                "exe_path": exe_str,
                                "severity": "high",
                                "category": "Phân luồng GPU Game",
                                "title": f"Game {os.path.basename(exe_str)} chưa khóa ưu tiên Card rời",
                                "current_label": "Đang chạy iGPU (Gây nóng CPU)" if is_igpu else "Mặc định (Chưa khóa dGPU)",
                                "recommended_label": f"Ưu tiên {dgpu_label} (High Performance)",
                                "reason": "Khóa GpuPreference=2 buộc Windows xuất khung hình game trực tiếp qua card rời, tránh dồn tải vào nhân đồ họa trên CPU.",
                                "requires_admin": False,
                            })
                except OSError:
                    break
    except OSError:
        pass

    return findings


def _fast_estimate_user_temp_junk(cat: dict, time_budget_sec: float = 1.2) -> dict:
    """Single-pass fast estimation of User Temp total & deletable junk without opening every file."""
    if not cat:
        return {"total_bytes": 0, "total_formatted": "0 B", "total_files": 0, "deletable_bytes": 0, "deletable_files": 0}

    start_ts = time.monotonic()
    now_wall = time.time()
    total_bytes = 0
    total_files = 0
    deletable_bytes = 0
    deletable_files = 0
    budget_hit = False

    for base_path in expand_category_paths(cat):
        if os.path.isfile(base_path):
            try:
                st = os.stat(base_path)
                sz = st.st_size
                total_bytes += sz
                total_files += 1
                if (now_wall - st.st_mtime) >= 60.0:
                    deletable_bytes += sz
                    deletable_files += 1
            except OSError:
                pass
            continue

        stack = [base_path]
        while stack:
            if (time.monotonic() - start_ts) >= time_budget_sec:
                budget_hit = True
                break
            cur = stack.pop()
            try:
                with os.scandir(cur) as it:
                    for entry in it:
                        try:
                            if entry.is_file(follow_symlinks=False):
                                st = entry.stat(follow_symlinks=False)
                                sz = st.st_size
                                total_bytes += sz
                                total_files += 1
                                # Files touched in the last 60s are likely held open by active apps
                                if (now_wall - st.st_mtime) >= 60.0:
                                    deletable_bytes += sz
                                    deletable_files += 1
                            elif entry.is_dir(follow_symlinks=False):
                                # Skip active PyInstaller _MEI* runtime directories
                                if not entry.name.startswith("_MEI"):
                                    stack.append(entry.path)
                        except OSError:
                            pass
                        if (total_files & 255) == 0 and (time.monotonic() - start_ts) >= time_budget_sec:
                            budget_hit = True
                            break
            except OSError:
                pass
            if budget_hit:
                break
        if budget_hit:
            break

    return {
        "total_bytes": total_bytes,
        "total_formatted": format_bytes(total_bytes),
        "total_files": total_files,
        "deletable_bytes": deletable_bytes,
        "deletable_files": deletable_files,
    }


# ==============================================================================
# MODULE 9: AI SECURITY & THREAT SCANNER (MALWARE, TOKEN STEALER & STEALTH MINER)
# ==============================================================================

QUARANTINE_DIR = os.path.join(CONFIG_DIR, "Quarantine")

_MINER_EXE_NAMES = {
    "xmrig", "t-rex", "trex", "nbminer", "gminer", "lolminer", "phoenixminer",
    "ethminer", "teamredminer", "bzminer", "rigel", "srbminer", "srbminer-multi",
    "nanominer", "nicehash", "excavator", "cpuminer", "minerd", "ccminer",
    "claymore", "kawpowminer", "wildrig", "onezerominer", "xmrig-nvidia", "xmrig-cuda",
}

_MINER_CMD_PATTERNS = re.compile(
    r"(?:stratum\+tcp://|stratum\+ssl://|stratum2\+tcp://|--donate-level|"
    r"--algo\s*=?\s*(?:rx/|randomx|ethash|etchash|kawpow|autolykos|cryptonight)|"
    r"nanopool\.org|2miners\.com|f2pool\.com|ethermine\.org|hiveon\.net|"
    r"unmineable\.com|supportxmr\.com|herominers\.com)",
    re.IGNORECASE,
)

_SYSTEM_MASQUERADE_EXES = {
    "svchost.exe", "csrss.exe", "lsass.exe", "services.exe", "winlogon.exe",
    "explorer.exe", "dwm.exe", "taskhostw.exe", "smss.exe", "wininit.exe",
}

_STEALER_CMD_PATTERNS = re.compile(
    r"(?:discord(?:app)?\.com/api/webhooks/|api\.telegram\.org/bot|"
    r"FromBase64String.*(?:Invoke-Expression|\biex\b)|"
    r"-enc(?:odedcommand)?\s+[A-Za-z0-9+/=]{40,}|"
    r"DownloadString\s*\(|(?:Login Data|Local State|Web Data).*leveldb)",
    re.IGNORECASE,
)

_SUSPICIOUS_DROPPER_DIRS = (
    "\\appdata\\local\\temp\\",
    "\\windows\\temp\\",
    "\\users\\public\\",
)

_SAFE_GPU_OR_APP_HINTS = (
    "\\windows\\", "\\program files\\", "\\program files (x86)\\",
    "discord.exe", "browser.exe", "chrome.exe", "msedge.exe", "brave.exe",
    "opera.exe", "code.exe", "antigravity", "steam", "epic", "riot",
    "obs64.exe", "nvidia", "cleanpc", "python.exe", "pythonw.exe",
    "ipsmonitor.exe", "spotify.exe", "zalo", "telegram.exe",
)

_SAFE_STARTUP_NAMES = {
    "cleanpcmaster", "discord", "steam", "onedrive", "spotify",
    "edge", "msedge", "chrome", "coccoc", "securityhealth",
    "rtk", "realtek", "nvidia", "igfx", "amd", "idesktop",
}

_DISCORD_STEALER_KEYWORDS = (
    "webhook", "discord.com/api/webhooks", "discordapp.com/api/webhooks",
    "https.request", "http.request", "fetch(", "eval(", "buffer.from",
    "local state", "login data", "leveldb", "api.telegram.org",
)

_HOSTS_HIJACK_DOMAINS = (
    "virustotal.com", "malwarebytes.com", "kaspersky.com", "bitdefender.com",
    "avast.com", "eset.com", "windowsupdate.com", "microsoft.com",
)


class _PROCESSENTRY32W(ctypes.Structure):
    _fields_ = [
        ("dwSize", wintypes.DWORD),
        ("cntUsage", wintypes.DWORD),
        ("th32ProcessID", wintypes.DWORD),
        ("th32DefaultHeapID", ctypes.c_void_p),
        ("th32ModuleID", wintypes.DWORD),
        ("cntThreads", wintypes.DWORD),
        ("th32ParentProcessID", wintypes.DWORD),
        ("pcPriClassBase", wintypes.LONG),
        ("dwFlags", wintypes.DWORD),
        ("szExeFile", ctypes.c_wchar * 260),
    ]


class _UNICODE_STRING(ctypes.Structure):
    _fields_ = [
        ("Length", wintypes.USHORT),
        ("MaximumLength", wintypes.USHORT),
        ("Buffer", ctypes.c_void_p),
    ]


def _get_running_processes_fast() -> list:
    """Retrieve active processes with PID, name, path, and command line via native Win32 APIs (~10ms)."""
    procs = []
    snap = None
    try:
        k32 = ctypes.WinDLL("kernel32")
        nt = ctypes.WinDLL("ntdll")
        k32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
        k32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
        k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        k32.OpenProcess.restype = wintypes.HANDLE
        k32.CloseHandle.argtypes = [wintypes.HANDLE]
        k32.QueryFullProcessImageNameW.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD)]
        nt.NtQueryInformationProcess.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.ULONG, ctypes.POINTER(wintypes.ULONG)]

        snap = k32.CreateToolhelp32Snapshot(0x2, 0)
        if not snap or snap == wintypes.HANDLE(-1).value:
            return procs

        pe = _PROCESSENTRY32W()
        pe.dwSize = ctypes.sizeof(_PROCESSENTRY32W)
        path_buf = ctypes.create_unicode_buffer(1024)
        cmd_buf = ctypes.create_string_buffer(8192)
        ret_len = wintypes.ULONG()

        if k32.Process32FirstW(snap, ctypes.byref(pe)):
            while True:
                pid = int(pe.th32ProcessID)
                if pid > 4:
                    exe_path = ""
                    cmd_line = ""
                    hp = k32.OpenProcess(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
                    if hp:
                        try:
                            sz = wintypes.DWORD(1024)
                            if k32.QueryFullProcessImageNameW(hp, 0, path_buf, ctypes.byref(sz)):
                                exe_path = path_buf.value
                            if nt.NtQueryInformationProcess(hp, 60, cmd_buf, 8192, ctypes.byref(ret_len)) == 0:
                                us = _UNICODE_STRING.from_buffer(cmd_buf)
                                if us.Buffer and us.Length > 0:
                                    cmd_line = ctypes.wstring_at(us.Buffer, us.Length // 2)
                        finally:
                            k32.CloseHandle(hp)
                    procs.append({
                        "pid": pid,
                        "name": pe.szExeFile,
                        "path": exe_path,
                        "cmd": cmd_line,
                    })
                if not k32.Process32NextW(snap, ctypes.byref(pe)):
                    break
    except Exception:
        pass
    finally:
        if snap and snap != wintypes.HANDLE(-1).value:
            try:
                ctypes.WinDLL("kernel32").CloseHandle(snap)
            except Exception:
                pass
    return procs


def _get_nvidia_gpu_pids() -> dict:
    """Return {pid: process_name} currently holding NVIDIA GPU context via nvidia-smi."""
    global _nvidia_smi_checked, _nvidia_smi_path
    if not _nvidia_smi_checked:
        _nvidia_smi_path = shutil.which("nvidia-smi")
        _nvidia_smi_checked = True
    if not _nvidia_smi_path:
        return {}

    gpu_pids = {}
    with _nvidia_smi_lock:
        try:
            flags = subprocess.CREATE_NO_WINDOW if hasattr(subprocess, "CREATE_NO_WINDOW") else 0x08000000
            res = subprocess.run(
                [_nvidia_smi_path],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="ignore",
                creationflags=flags,
                timeout=2,
            )
            if res.returncode == 0 and res.stdout:
                in_procs = False
                for line in res.stdout.splitlines():
                    if "Processes:" in line:
                        in_procs = True
                        continue
                    if not in_procs:
                        continue
                    m = re.match(r"^\|\s*\d+\s+\S+\s+\S+\s+(\d+)\s+[CG+]+\s+(.+?)\s+(?:\d+\s*MiB|N/A)\s*\|$", line.strip())
                    if m:
                        gpu_pids[int(m.group(1))] = m.group(2).strip()
        except Exception:
            pass
    return gpu_pids


def _quarantine_file(file_path: str) -> str:
    """Safely move a suspicious non-system file into Quarantine so it cannot execute."""
    if not file_path or not os.path.isfile(file_path):
        return ""
    norm = os.path.normcase(os.path.abspath(file_path))
    windir_norm = os.path.normcase(os.path.abspath(_WINDIR))
    if norm.startswith(windir_norm + os.sep):
        return ""
    os.makedirs(QUARANTINE_DIR, exist_ok=True)
    ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    base = os.path.basename(file_path)
    dst = os.path.join(QUARANTINE_DIR, f"{ts}_{base}.quarantine")
    shutil.move(file_path, dst)
    return dst


def scan_security_threats() -> dict:
    """AI Threat Scanner: detect malware, Discord/browser token stealers, and stealth GPU/CPU miners."""
    t0 = time.perf_counter()
    threats = []
    seen_ids = set()

    def _add_threat(item: dict):
        if item["id"] not in seen_ids:
            seen_ids.add(item["id"])
            threats.append(item)

    with ThreadPoolExecutor(max_workers=2) as pool:
        f_procs = pool.submit(_get_running_processes_fast)
        f_gpu = pool.submit(_get_nvidia_gpu_pids)
        procs = f_procs.result()
        gpu_pids = f_gpu.result()

    my_pid = os.getpid()
    parent_pid = os.getppid()
    windir_low = os.path.normcase(os.path.abspath(_WINDIR))

    # Detectors A, B, C2: Process behavior, masquerading, cryptominers, stealer command lines
    for p in procs:
        pid = p["pid"]
        if pid in (my_pid, parent_pid):
            continue
        name = p["name"]
        name_low = name.lower()
        stem = os.path.splitext(name_low)[0]
        path = p["path"]
        path_low = os.path.normcase(path) if path else ""
        cmd = p["cmd"]
        cmd_low = cmd.lower()

        # Skip CleanPC's own Win32_Process inspection PowerShell
        if name_low == "powershell.exe" and "win32_process" in cmd_low and "convertto-json" in cmd_low:
            continue

        # A1. Known Cryptominer executable or mining pool command line
        if stem in _MINER_EXE_NAMES or (cmd and _MINER_CMD_PATTERNS.search(cmd)):
            _add_threat({
                "id": f"threat_kill:{pid}:{path or name}",
                "action_type": "threat_kill",
                "pid": pid,
                "exe_path": path,
                "severity": "high",
                "category": "Đào Coin GPU/CPU Ẩn",
                "title": f"Phát hiện tiến trình đào coin ẩn: {name} (PID {pid})",
                "current_label": path or cmd[:90] or name,
                "recommended_label": "Diệt tiến trình & Cách ly tệp (Quarantine)",
                "reason": "Tiến trình khớp chữ ký phần mềm đào coin hoặc kết nối pool đào tiền ảo (stratum/RandomX/Ethash), gây hao GPU/CPU và giật lag nặng.",
                "requires_admin": False,
            })
            continue

        # B. System process masquerading outside C:\Windows
        if name_low in _SYSTEM_MASQUERADE_EXES and path_low and not path_low.startswith(windir_low + os.sep):
            _add_threat({
                "id": f"threat_kill:{pid}:{path}",
                "action_type": "threat_kill",
                "pid": pid,
                "exe_path": path,
                "severity": "high",
                "category": "Mã Độc Giả Mạo Hệ Thống",
                "title": f"Tiến trình giả mạo tệp hệ thống Windows: {name} (PID {pid})",
                "current_label": path,
                "recommended_label": "Diệt tiến trình & Cách ly ngay",
                "reason": f"Tệp hệ thống {name} hợp lệ chỉ được chạy từ {windir_low}, nhưng tiến trình này đang chạy từ thư mục lạ (dấu hiệu Trojan/Miner giả dạng).",
                "requires_admin": False,
            })
            continue

        # C2. Token stealer / encoded PowerShell / webhook exfiltration command lines
        if cmd and "cleanpc" not in cmd_low and _STEALER_CMD_PATTERNS.search(cmd):
            _add_threat({
                "id": f"threat_kill:{pid}:{path or name}",
                "action_type": "threat_kill",
                "pid": pid,
                "exe_path": path,
                "severity": "high",
                "category": "Mã Đánh Cắp Token / Script Độc Hại",
                "title": f"Phát hiện script nghi đánh cắp token / mã hóa ẩn: {name} (PID {pid})",
                "current_label": cmd[:110],
                "recommended_label": "Diệt tiến trình & Cách ly tệp nguồn",
                "reason": "Dòng lệnh chứa dấu hiệu giải mã payload ẩn (-EncodedCommand / IEX) hoặc gửi dữ liệu qua Discord Webhook / Telegram Bot / đọc DB trình duyệt.",
                "requires_admin": False,
            })
            continue

        # A2. Unknown GPU-consuming process running from high-risk dropper folders
        if pid in gpu_pids and path_low:
            is_safe = any(h in path_low or h in name_low for h in _SAFE_GPU_OR_APP_HINTS)
            in_dropper = any(d in path_low for d in _SUSPICIOUS_DROPPER_DIRS)
            if in_dropper and not is_safe:
                _add_threat({
                    "id": f"info:threat_gpu:{pid}",
                    "action_type": "advisory",
                    "pid": pid,
                    "exe_path": path,
                    "severity": "high",
                    "category": "Đào Coin GPU Ẩn",
                    "title": f"Tiến trình lạ đang dùng card rời từ thư mục tạm: {name} (PID {pid})",
                    "current_label": path,
                    "recommended_label": "Kiểm tra & Dừng nếu không phải phần mềm bạn cài",
                    "reason": "Ứng dụng đang chiếm ngữ cảnh GPU NVIDIA trực tiếp từ thư mục Temp/Public không rõ nguồn gốc, có nguy cơ đào coin ẩn gây tụt FPS.",
                    "requires_admin": False,
                })

    # Detector C1: Discord Desktop Core client injection (Token Stealer)
    discord_checked = 0
    if _LOCALAPPDATA:
        pattern = os.path.join(_LOCALAPPDATA, "Discord*", "app-*", "modules", "discord_desktop_core*", "discord_desktop_core", "index.js")
        for idx_path in glob.glob(pattern):
            discord_checked += 1
            try:
                sz = os.path.getsize(idx_path)
                with open(idx_path, "r", encoding="utf-8", errors="ignore") as f:
                    content = f.read(8192)
                low_c = content.lower()
                is_clean_stub = (sz <= 160 and "core.asar" in low_c and not any(k in low_c for k in _DISCORD_STEALER_KEYWORDS))
                if not is_clean_stub and (sz > 160 or any(k in low_c for k in _DISCORD_STEALER_KEYWORDS)):
                    _add_threat({
                        "id": f"threat_discord_fix:{idx_path}",
                        "action_type": "threat_discord_fix",
                        "exe_path": idx_path,
                        "severity": "high",
                        "category": "Mã Đánh Cắp Token",
                        "title": "Phát hiện mã tiêm nhiễm đánh cắp Token trong Discord (discord_desktop_core)",
                        "current_label": f"{idx_path} ({sz} bytes - đã bị sửa đổi)",
                        "recommended_label": "Cách ly mã độc & Khôi phục index.js sạch",
                        "reason": "Tệp khởi chạy lõi Discord bị chèn mã lạ (vượt chuẩn stub core.asar), thường dùng để đánh cắp token tài khoản khi đăng nhập.",
                        "requires_admin": False,
                    })
            except OSError:
                pass

    # Detector D: Suspicious Startup Persistence (Registry Run + Startup Folder)
    startup_checked = 0
    import winreg
    for hive_name, hive_root in [("HKCU", winreg.HKEY_CURRENT_USER), ("HKLM", winreg.HKEY_LOCAL_MACHINE)]:
        try:
            with winreg.OpenKey(hive_root, REG_RUN_KEY, 0, winreg.KEY_READ) as rk:
                idx = 0
                while True:
                    try:
                        val_name, val_data, _ = winreg.EnumValue(rk, idx)
                        idx += 1
                        startup_checked += 1
                        vn_low = str(val_name).lower()
                        vd_str = str(val_data or "")
                        vd_low = vd_str.lower()
                        if any(s in vn_low or s in vd_low for s in _SAFE_STARTUP_NAMES):
                            continue
                        bad_loc = any(d in vd_low for d in _SUSPICIOUS_DROPPER_DIRS)
                        bad_script = bool(re.search(r"\b(?:mshta|wscript|cscript)\b|(?:\.vbs|\.hta|\.jse?)\b", vd_low)) and (
                            "\\appdata\\" in vd_low or "\\temp\\" in vd_low or "http" in vd_low
                        )
                        bad_ps = "powershell" in vd_low and bool(re.search(r"-enc|\biex\b|downloadstring|-w\s+hidden", vd_low))
                        if bad_loc or bad_script or bad_ps:
                            _add_threat({
                                "id": f"threat_startup_remove:{hive_name}:{val_name}",
                                "action_type": "threat_startup_remove",
                                "hive": hive_name,
                                "entry_name": str(val_name),
                                "startup_cmd": vd_str,
                                "severity": "high",
                                "category": "Mã Độc Khởi Động Ngầm",
                                "title": f"Mục tự khởi động đáng ngờ ({hive_name}\\Run): {val_name}",
                                "current_label": vd_str[:110],
                                "recommended_label": "Gỡ bỏ khỏi Startup & Ghi nhật ký cách ly",
                                "reason": "Mục khởi động chạy từ thư mục tạm hoặc thực thi script ẩn (mshta/wscript/PowerShell mã hóa), thường dùng để hồi sinh mã độc sau khi khởi động lại.",
                                "requires_admin": (hive_name == "HKLM"),
                            })
                    except OSError:
                        break
        except OSError:
            pass

    appdata_roaming = os.environ.get("APPDATA", "")
    if appdata_roaming:
        startup_dir = os.path.join(appdata_roaming, r"Microsoft\Windows\Start Menu\Programs\Startup")
        if os.path.isdir(startup_dir):
            try:
                for entry in os.scandir(startup_dir):
                    if not entry.is_file(follow_symlinks=False):
                        continue
                    startup_checked += 1
                    ext = os.path.splitext(entry.name)[1].lower()
                    if ext in (".vbs", ".vbe", ".js", ".jse", ".hta", ".ps1", ".bat", ".cmd"):
                        _add_threat({
                            "id": f"threat_startup_remove:FOLDER:{entry.name}",
                            "action_type": "threat_startup_remove",
                            "hive": "FOLDER",
                            "entry_name": entry.name,
                            "startup_file": entry.path,
                            "severity": "high",
                            "category": "Mã Độc Khởi Động Ngầm",
                            "title": f"Tệp script tự chạy đáng ngờ trong Startup: {entry.name}",
                            "current_label": entry.path,
                            "recommended_label": "Chuyển tệp vào thư mục Cách ly (Quarantine)",
                            "reason": "Tệp script (.vbs/.js/.hta/.ps1/.bat) nằm trực tiếp trong thư mục Startup có nguy cơ thực thi mã độc ngầm mỗi lần mở máy.",
                            "requires_admin": False,
                        })
            except OSError:
                pass

    # Detector E: Defender Broad Exclusion Tampering & Hosts Hijack (advisory)
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths", 0, winreg.KEY_READ) as dk:
            idx = 0
            while True:
                try:
                    excl_path, _, _ = winreg.EnumValue(dk, idx)
                    idx += 1
                    norm_e = str(excl_path).strip().lower().rstrip("\\")
                    if norm_e in ("c:", "d:", "c:\\users", "%temp%", "%appdata%"):
                        _add_threat({
                            "id": f"info:threat_defender_excl:{norm_e}",
                            "action_type": "advisory",
                            "severity": "high",
                            "category": "Cảnh Báo Tampering Defender",
                            "title": f"Windows Defender đang bị loại trừ toàn bộ thư mục rộng ({excl_path})",
                            "current_label": str(excl_path),
                            "recommended_label": "Mở Windows Security để xóa loại trừ đáng ngờ",
                            "reason": "Mã độc thường thêm C:\\ hoặc %APPDATA% vào danh sách loại trừ của Defender để ẩn mình không bị quét.",
                            "requires_admin": False,
                        })
                except OSError:
                    break
    except OSError:
        pass

    hosts_path = os.path.join(_WINDIR, r"System32\drivers\etc\hosts")
    if os.path.isfile(hosts_path):
        try:
            with open(hosts_path, "r", encoding="utf-8", errors="ignore") as hf:
                for line in hf:
                    clean_l = line.split("#", 1)[0].strip().lower()
                    if not clean_l:
                        continue
                    if (clean_l.startswith("127.0.0.1") or clean_l.startswith("0.0.0.0")) and any(dom in clean_l for dom in _HOSTS_HIJACK_DOMAINS):
                        _add_threat({
                            "id": "info:threat_hosts_hijack",
                            "action_type": "advisory",
                            "severity": "high",
                            "category": "Chặn Tên Miền Bảo Mật (Hosts)",
                            "title": "Tệp hosts Windows đang chặn truy cập trang bảo mật / cập nhật",
                            "current_label": clean_l[:100],
                            "recommended_label": "Kiểm tra & xóa dòng chặn trong System32\\drivers\\etc\\hosts",
                            "reason": "Mã độc thường sửa tệp hosts để chặn phần mềm diệt virus hoặc trang tải công cụ bảo mật.",
                            "requires_admin": False,
                        })
                        break
        except OSError:
            pass

    return {
        "status": "clean" if not threats else "threats_found",
        "threats_count": len(threats),
        "findings": threats,
        "scanned": {
            "processes": len(procs),
            "gpu_processes": len(gpu_pids),
            "discord_modules": discord_checked,
            "startup_entries": startup_checked,
        },
        "scan_ms": round((time.perf_counter() - t0) * 1000, 1),
    }


def remediate_security_threat(finding: dict) -> str:
    """Safely terminate, quarantine, and clean a detected threat finding."""
    atype = finding.get("action_type", "")
    flags = subprocess.CREATE_NO_WINDOW if hasattr(subprocess, "CREATE_NO_WINDOW") else 0x08000000

    if atype == "threat_kill":
        pid = int(finding.get("pid") or 0)
        exe_path = finding.get("exe_path") or ""
        if pid > 4 and pid != os.getpid():
            subprocess.run(["taskkill", "/F", "/PID", str(pid)], capture_output=True, creationflags=flags, timeout=5)
        low_p = exe_path.lower()
        if exe_path and os.path.isfile(exe_path) and (
            any(d in low_p for d in _SUSPICIOUS_DROPPER_DIRS) or "\\appdata\\" in low_p
        ):
            _quarantine_file(exe_path)
        return f"Đã dừng tiến trình (PID {pid}) và cách ly tệp nếu nằm ở vùng rủi ro."

    if atype == "threat_discord_fix":
        idx_path = finding.get("exe_path") or ""
        if not idx_path or not os.path.isfile(idx_path):
            raise FileNotFoundError(f"Không tìm thấy tệp Discord: {idx_path}")
        _quarantine_file(idx_path)
        with open(idx_path, "w", encoding="utf-8") as f:
            f.write("module.exports = require('./core.asar');\n")
        return "Đã cách ly mã tiêm nhiễm và khôi phục tệp index.js sạch cho Discord."

    if atype == "threat_startup_remove":
        hive = finding.get("hive", "")
        entry_name = finding.get("entry_name", "")
        if hive == "FOLDER":
            fp = finding.get("startup_file", "")
            if fp and os.path.isfile(fp):
                _quarantine_file(fp)
            return f"Đã cách ly script khởi động: {entry_name}"
        import winreg
        root = winreg.HKEY_CURRENT_USER if hive == "HKCU" else winreg.HKEY_LOCAL_MACHINE
        with winreg.OpenKey(root, REG_RUN_KEY, 0, winreg.KEY_SET_VALUE) as rk:
            winreg.DeleteValue(rk, entry_name)
        os.makedirs(QUARANTINE_DIR, exist_ok=True)
        with open(os.path.join(QUARANTINE_DIR, "startup_removed.log"), "a", encoding="utf-8") as lf:
            lf.write(f"[{datetime.datetime.now().isoformat()}] {hive}\\{entry_name} = {finding.get('startup_cmd', '')}\n")
        return f"Đã gỡ mục khởi động đáng ngờ: {entry_name}"

    raise ValueError(f"Unknown threat remediation action: {atype}")


def analyze_system_ai(ai_profile: str = None) -> dict:
    """AI-assisted hardware profiling, security threat scan & diagnostic scanner returning actionable findings."""
    if ai_profile in _VALID_AI_PROFILES:
        save_settings({"ai_profile": ai_profile})
    resolved_profile = _resolve_ai_profile(ai_profile)

    user_temp_cat = next((c for c in JUNK_CATEGORIES if c["id"] == "user_temp"), None)
    with ThreadPoolExecutor(max_workers=3) as pool:
        f_tuning = pool.submit(get_system_tuning_status, resolved_profile)
        f_temp = pool.submit(_fast_estimate_user_temp_junk, user_temp_cat)
        f_sec = pool.submit(scan_security_threats)
        tuning = f_tuning.result()
        temp_scan = f_temp.result()
        security_scan = f_sec.result()

    hw = tuning["hardware_profile"]
    display_mux = tuning["display_mux"]
    telemetry = tuning["telemetry"]
    mem = get_memory_status()

    deletable_temp_bytes = temp_scan["deletable_bytes"]
    deletable_temp_files = temp_scan["deletable_files"]

    dgpu_label = telemetry["name"] if telemetry.get("available") else hw.get("primary_gpu_name", "Card đồ họa")
    igpu_short = display_mux.get("igpu_short", "iGPU")

    findings = []
    group_cat_map = {
        "nvidia": "Card Đồ Họa NVIDIA",
        "power": "CPU & Nguồn Điện",
        "windows": "Windows & Tài Nguyên Nền",
        "network": "Mạng & Ping Game",
    }
    high_priority_ids = {
        "cpu_freq_cap", "nv_optimus", "win_hags", "nv_power_mode", "nv_shader_cache",
        "cpu_boost_ac", "win_gamemode", "win_gamedvr", "win_vrr", "win_mpo_off", "win_tdr_delay",
        "net_throttling", "win_mmcss_games", "cpu_core_parking",
    }

    # 1. Scan all tuning settings
    for s in tuning["settings"]:
        if not s.get("available") or s.get("is_optimal"):
            continue
        if s["type"] == "toggle":
            cur_lbl = "Đang Bật" if s["current"] else "Đang Tắt"
            rec_lbl = "Bật" if s["optimal"] else "Tắt"
        else:
            opts = {str(o["value"]): o["label"] for o in (s.get("options") or [])}
            cur_lbl = opts.get(str(s["current"]), str(s["current"]))
            rec_lbl = opts.get(str(s["optimal"]), str(s["optimal"]))

        findings.append({
            "id": f"setting:{s['id']}",
            "action_type": "setting",
            "setting_id": s["id"],
            "target_value": s["optimal"],
            "severity": "high" if s["id"] in high_priority_ids else "medium",
            "category": group_cat_map.get(s["group"], "Tối ưu hệ thống"),
            "title": s["label"],
            "current_label": cur_lbl,
            "recommended_label": rec_lbl,
            "reason": s["desc"],
            "requires_admin": bool(s.get("requires_admin", False)),
        })

    # 2. Scan Game GPU routing
    findings.extend(_scan_game_gpu_findings(dgpu_label, display_mux))

    # 3. Scan Background iGPU offload (Hybrid Optimus) or detect iGPU conflict (dGPU-only MUX)
    if hw.get("can_offload_igpu"):
        for app in tuning.get("offload_apps", []):
            if not app.get("is_igpu"):
                findings.append({
                    "id": f"offload:{app['path']}",
                    "action_type": "offload",
                    "exe_path": app["path"],
                    "severity": "medium",
                    "category": "Tiết kiệm nhiệt GPU nền",
                    "title": f"Ứng dụng nền {app['name']} chưa tách sang {igpu_short}",
                    "current_label": app.get("current_pref", "Mặc định Windows"),
                    "recommended_label": f"Chạy trên {igpu_short} (Tiết kiệm điện)",
                    "reason": f"Tách trình duyệt/app nền sang {igpu_short} giúp card rời hạ xung ngủ mát khi không chơi game.",
                    "requires_admin": False,
                })
    elif hw.get("dgpu_only"):
        conflicts = _find_conflicting_igpu_prefs()
        if conflicts:
            unique_names = list(dict.fromkeys(os.path.basename(p) for p in conflicts))
            sample = ", ".join(unique_names[:4]) + ("..." if len(unique_names) > 4 else "")
            findings.append({
                "id": "action:clear_dgpu_only_igpu_conflicts",
                "action_type": "clear_igpu_conflicts",
                "severity": "high",
                "category": "Xung đột MUX GPU-Only",
                "title": f"Phát hiện {len(conflicts)} mục ứng dụng bị ép {igpu_short} gây xung đột ở chế độ NVIDIA GPU only",
                "current_label": f"{len(conflicts)} mục gắn GpuPreference=1 ({sample})",
                "recommended_label": "Gỡ GpuPreference=1 để chạy thẳng trên card rời (Hết giật lag DWM)",
                "reason": f"Màn hình đang khóa trực tiếp qua {dgpu_label} nhưng các app nền lại bị ép render trên {igpu_short}, buộc Windows copy ngược khung hình qua PCIe gây drop FPS và micro-stutter.",
                "requires_admin": False,
            })

    # 4. Scan RAM & Standby Cache pressure
    if mem["used_percent"] >= 75 or (
        tuning["is_admin"]
        and mem["used_percent"] >= 65
        and mem["system_cache_bytes"] >= int(4.0 * (1024**3))
    ):
        findings.append({
            "id": "action:clean_memory",
            "action_type": "clean_memory",
            "severity": "medium",
            "category": "Bộ nhớ RAM & Cache",
            "title": f"Bộ nhớ đệm Standby Cache & RAM đang chiếm cao ({mem['used_percent']}% RAM, {mem['system_cache_formatted']} Cache)",
            "current_label": f"Đang dùng {mem['used_formatted']} (Cache {mem['system_cache_formatted']})",
            "recommended_label": "Giải phóng Standby List & Working Sets nhàn rỗi",
            "reason": "Giải phóng bộ nhớ đệm tích tụ giúp ngăn chặn hiện tượng khựng khung hình (micro-stutter) khi vào game hoặc mở tác vụ nặng.",
            "requires_admin": False,
        })

    # 5. Scan User Temp junk (only unlocked/deletable bytes >= 150 MB)
    if deletable_temp_bytes >= 150 * 1024 * 1024:
        del_fmt = format_bytes(deletable_temp_bytes)
        findings.append({
            "id": "action:clean_user_temp",
            "action_type": "clean_user_temp",
            "severity": "low",
            "category": "Tệp tạm & Rác ổ cứng",
            "title": f"Tồn đọng {del_fmt} ({deletable_temp_files} tệp có thể dọn) trong thư mục User Temp",
            "current_label": del_fmt,
            "recommended_label": "Dọn sạch tệp tạm an toàn",
            "reason": "Xóa các tệp rác tạm sinh ra từ trình biên dịch, trình duyệt và phần mềm giúp giảm phân mảnh I/O ổ cứng SSD.",
            "requires_admin": False,
        })

    # 6. Auto-Clean RAM Daemon recommendation for low-spec PCs or cool_low_spec profile
    daemon_enabled = bool(memory_daemon.get_config().get("enabled"))
    if (hw.get("is_low_spec") or resolved_profile == "cool_low_spec") and not daemon_enabled:
        findings.append({
            "id": "action:enable_ram_daemon",
            "action_type": "enable_ram_daemon",
            "severity": "high" if hw.get("is_low_spec") else "medium",
            "category": "Bộ nhớ RAM & Cache",
            "title": "Chưa bật Tự động dọn RAM ngầm (Auto-Clean Daemon 75%)",
            "current_label": "Đang Tắt",
            "recommended_label": "Bật tự động dọn RAM khi vượt 75%",
            "reason": "Với máy cấu hình thấp hoặc chế độ Siêu Mát & Tiết Kiệm RAM, bật daemon tự dọn RAM ở ngưỡng 75% giúp chống tràn RAM và giật lag.",
            "requires_admin": False,
        })

    # 7. GPU Thermal & Idle-P0 advisory diagnostics
    if telemetry.get("available") and telemetry.get("temp_c") is not None and telemetry["temp_c"] >= 80:
        findings.append({
            "id": "info:gpu_thermal_high",
            "action_type": "advisory",
            "severity": "high",
            "category": "Cảnh báo Nhiệt độ GPU",
            "title": f"Nhiệt độ GPU đang cao ({telemetry['temp_c']:.0f}°C)",
            "current_label": f"{telemetry['temp_c']:.0f}°C",
            "recommended_label": "Dưới 80°C (Kiểm tra tản nhiệt / dùng profile Siêu Mát)",
            "reason": "GPU đang chạm ngưỡng nhiệt cao (>=80°C), có thể gây giảm xung (thermal throttling). Hãy vệ sinh khe gió, kê cao máy hoặc chọn chế độ Siêu Mát.",
            "requires_admin": False,
        })

    def _is_stuck_idle_p0(t: dict) -> bool:
        return bool(
            t.get("available")
            and t.get("util_pct") is not None
            and t["util_pct"] < 10
            and t.get("clock_mhz")
            and t["clock_mhz"] > 1000
            and (t.get("mem_used_mb") or 0) >= 150
            and (t.get("temp_c") is None or t["temp_c"] >= 50)
            and (t.get("power_w") is None or t["power_w"] >= 22.0)
        )

    if _is_stuck_idle_p0(telemetry):
        time.sleep(0.5)
        tele_confirm = _get_nvidia_telemetry()
        if _is_stuck_idle_p0(tele_confirm):
            findings.append({
                "id": "info:gpu_idle_p0",
                "action_type": "advisory",
                "severity": "medium",
                "category": "Trạng thái nguồn GPU",
                "title": f"GPU đang kẹt xung cao khi nhàn rỗi ({tele_confirm['clock_mhz']:.0f} MHz @ {tele_confirm['util_pct']:.0f}%)",
                "current_label": f"{tele_confirm['clock_mhz']:.0f} MHz ({tele_confirm.get('pstate', '-')})",
                "recommended_label": "Hạ xung nghỉ P8 (<400 MHz)",
                "reason": "Card rời đang giữ xung cao liên tục dù tải dưới 10%. Hãy giữ chế độ nguồn NVIDIA Normal, tách trình duyệt sang iGPU hoặc đóng ứng dụng 3D chạy ngầm.",
                "requires_admin": False,
            })

    sec_findings = security_scan.get("findings") or []
    findings.extend(sec_findings)

    sev_rank = {"high": 0, "medium": 1, "low": 2}
    findings.sort(key=lambda f: (0 if str(f.get("action_type", "")).startswith("threat_") else 1, sev_rank.get(f["severity"], 9)))

    if not findings:
        health_score = 100
    else:
        non_setting_penalty = sum(
            15 if str(f.get("action_type", "")).startswith("threat_")
            else (8 if f["severity"] == "high" else (4 if f["severity"] == "medium" else 2))
            for f in findings
            if f["action_type"] != "setting"
        )
        health_score = max(0, min(99, tuning["summary"]["score_pct"] - non_setting_penalty))

    hz_str = f"{tuning['display_hz']}Hz" if tuning["display_hz"] else "chuẩn"
    hw_intro = f"Đã nhận diện: {hw['form_factor_label']} • {hw['cpu_name']} • {dgpu_label} • Màn hình {hz_str}."
    sec_count = security_scan.get("threats_count", 0)
    sec_tag = (
        f" 🚨 PHÁT HIỆN {sec_count} mối đe dọa bảo mật (mã độc/token/đào coin)!"
        if sec_count > 0
        else " 🛡️ Bảo mật sạch (0 mã độc, 0 đánh cắp token, 0 đào coin GPU)."
    )
    if not findings:
        ai_summary = (
            f"{hw_intro}{sec_tag} Toàn bộ cấu hình CPU, GPU, phân luồng game/app nền, mạng, RAM và rác hệ thống đều đang ở trạng thái tối ưu nhất (100/100 điểm)."
        )
    else:
        high_n = sum(1 for f in findings if f["severity"] == "high")
        med_n = sum(1 for f in findings if f["severity"] == "medium")
        low_n = sum(1 for f in findings if f["severity"] == "low")
        parts = []
        if high_n:
            parts.append(f"{high_n} điểm quan trọng")
        if med_n:
            parts.append(f"{med_n} điểm trung bình")
        if low_n:
            parts.append(f"{low_n} điểm nhẹ")
        ai_summary = (
            f"{hw_intro}{sec_tag} AI phát hiện {len(findings)} điểm cần xử lý ({', '.join(parts)}). "
            f"Bạn có thể giữ nguyên tích chọn và bấm \"Tối Ưu Ngay Các Điểm Tìm Ra\" để xử lý tự động."
        )

    return {
        "ai_profile": resolved_profile,
        "timestamp": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "is_admin": tuning["is_admin"],
        "hardware_profile": hw,
        "display_hz": tuning["display_hz"],
        "display_mux": display_mux,
        "telemetry": telemetry,
        "memory": mem,
        "security": security_scan,
        "temp_junk_bytes": temp_scan["total_bytes"],
        "temp_junk_formatted": temp_scan["total_formatted"],
        "health_score": health_score,
        "findings_count": len(findings),
        "findings": findings,
        "ai_summary": ai_summary,
        "status": tuning,
    }


def apply_ai_recommendations(finding_ids: list = None, ai_profile: str = None) -> dict:
    """Automatically apply selected (or all) AI-detected optimization findings."""
    try:
        _ensure_tuning_backup()
    except Exception as e:
        return {
            "success": False,
            "partial": False,
            "need_admin": not is_admin(),
            "applied_count": 0,
            "applied_titles": [],
            "requires_reboot": False,
            "errors": [str(e)],
            "message": f"Không thể tạo bản sao lưu cấu hình: {e}",
        }
    analysis = analyze_system_ai(ai_profile=ai_profile)
    target_set = set(finding_ids) if finding_ids is not None else None
    to_apply = [
        f for f in analysis["findings"]
        if target_set is None or f["id"] in target_set
    ]

    applied_titles = []
    errors = []
    requires_reboot = False

    for f in to_apply:
        fid = f["id"]
        if fid.startswith("info:"):
            continue
        try:
            if fid.startswith("setting:"):
                meta = _apply_setting_action(f["setting_id"], f["target_value"])
                if meta.get("requires_reboot"):
                    requires_reboot = True
            elif fid.startswith("game_gpu:"):
                _reg_write_str("gpu_pref", f["exe_path"], "GpuPreference=2;")
            elif fid.startswith("offload:"):
                _reg_write_str("gpu_pref", f["exe_path"], "GpuPreference=1;")
            elif fid == "action:clean_memory":
                clean_memory()
            elif fid == "action:clean_user_temp":
                clean_junk_category("user_temp", use_recycle_bin=False)
            elif fid == "action:enable_ram_daemon":
                memory_daemon.update_config(enabled=True, threshold_pct=75.0)
            elif fid == "action:clear_dgpu_only_igpu_conflicts":
                _clear_conflicting_igpu_prefs()
            elif fid.startswith("threat_"):
                remediate_security_threat(f)
            applied_titles.append(f["title"])
        except Exception as e:
            errors.append(f"{f['title']}: {e}")

    fresh_analysis = analyze_system_ai(ai_profile=ai_profile)
    need_adm = bool(errors) and not is_admin()
    applied_count = len(applied_titles)
    actionable = [f for f in to_apply if not f["id"].startswith("info:")]

    if applied_count == 0 and not errors:
        msg = "Hệ thống đã đạt trạng thái tối ưu hoàn hảo, không có mục nào cần sửa."
    elif not errors:
        msg = f"AI đã tự động tối ưu xong {applied_count} điểm tìm ra!"
    elif need_adm:
        msg = f"Đã tối ưu {applied_count} điểm. {len(errors)} mục hệ thống cần quyền Administrator."
    else:
        msg = f"Đã tối ưu {applied_count} điểm. {len(errors)} mục không khả dụng trên phần cứng hiện tại."

    return {
        "success": (applied_count > 0 or not actionable) and len(errors) == 0,
        "partial": applied_count > 0 and len(errors) > 0,
        "need_admin": need_adm,
        "applied_count": applied_count,
        "applied_titles": applied_titles,
        "requires_reboot": requires_reboot,
        "errors": errors,
        "message": msg,
        "analysis": fresh_analysis,
        "status": fresh_analysis["status"],
    }


def _is_backup_already_optimal(b: dict) -> bool:
    """Return True if the saved tuning backup already reflects optimized settings."""
    pwr = b.get("power") or {}
    nv = b.get("nvidia") or {}
    reg = b.get("registry") or {}
    max_dc = (pwr.get("PROCTHROTTLEMAX") or {}).get("dc")
    boost_ac = (pwr.get("PERFBOOSTMODE") or {}).get("ac")
    nv_pm = (nv.get("0x1057eb71") or {}).get("value")
    return (
        max_dc == 85
        and boost_ac == 3
        and (nv_pm == 5 or not b.get("nvidia_available"))
        and reg.get("GameDVR_Enabled") == 0
    )


def restore_tuning_defaults() -> dict:
    """Restore original settings from tuning_backup.json, or Windows/NVIDIA factory defaults if backup is missing/already optimized."""
    errors = []
    use_backup = False
    b = {}

    if os.path.exists(TUNING_BACKUP_FILE):
        try:
            with open(TUNING_BACKUP_FILE, "r", encoding="utf-8") as f:
                b = json.load(f)
            use_backup = not _is_backup_already_optimal(b)
        except Exception:
            use_backup = False

    if use_backup:
        for key in _POWER_SETTING_GUIDS:
            pair = (b.get("power") or {}).get(key) or {}
            if pair.get("ac") is not None or pair.get("dc") is not None:
                try:
                    _set_powercfg_pair(key, ac=pair.get("ac"), dc=pair.get("dc"))
                except Exception as e:
                    errors.append(f"Power {key}: {e}")
            elif key in ("PROCFREQMAX", "PROCFREQMAX1"):
                try:
                    _set_powercfg_pair(key, ac=0, dc=0)
                except Exception as e:
                    errors.append(f"Power {key}: {e}")

        reg = b.get("registry", {})
        if reg.get("HwSchMode") is not None:
            try:
                _reg_write_dword("gfx_drivers", "HwSchMode", reg["HwSchMode"])
            except Exception as e:
                errors.append(f"HwSchMode: {e}")

        for b_key, pk, name in [
            ("AutoGameModeEnabled", "game_bar", "AutoGameModeEnabled"),
            ("AllowAutoGameMode", "game_bar", "AllowAutoGameMode"),
            ("GameDVR_Enabled", "game_cfg", "GameDVR_Enabled"),
            ("AppCaptureEnabled", "game_dvr", "AppCaptureEnabled"),
            ("EnableTransparency", "personalize", "EnableTransparency"),
            ("UwpGlobalUserDisabled", "uwp_bg", "GlobalUserDisabled"),
            ("EdgeBackgroundModeEnabled", "edge_policy", "BackgroundModeEnabled"),
            ("EdgeStartupBoostEnabled", "edge_policy", "StartupBoostEnabled"),
            ("ChromeBackgroundMode", "chrome_policy", "BackgroundModeEnabled"),
        ]:
            try:
                val = reg.get(b_key)
                if val is not None:
                    _reg_write_dword(pk, name, int(val))
                else:
                    _reg_delete_value(pk, name)
            except Exception as e:
                errors.append(f"{b_key}: {e}")

        for b_key, pk, name in [
            ("NetworkThrottlingIndex", "mmcss_sys", "NetworkThrottlingIndex"),
            ("SystemResponsiveness", "mmcss_sys", "SystemResponsiveness"),
            ("MmcssGpuPriority", "mmcss_games", "GPU Priority"),
            ("MmcssPriority", "mmcss_games", "Priority"),
            ("Win32PrioritySeparation", "prio_ctrl", "Win32PrioritySeparation"),
            ("DODownloadMode", "delivery_opt", "DODownloadMode"),
            ("OverlayTestMode", "dwm", "OverlayTestMode"),
            ("TdrDelay", "gfx_drivers", "TdrDelay"),
        ]:
            if b_key not in reg:
                continue
            try:
                val = reg.get(b_key)
                if val is not None:
                    _reg_write_dword(pk, name, int(val))
                else:
                    _reg_delete_value(pk, name)
            except Exception as e:
                errors.append(f"{b_key}: {e}")

        for b_key, pk, name in [
            ("MmcssSchedulingCategory", "mmcss_games", "Scheduling Category"),
            ("MmcssSfioPriority", "mmcss_games", "SFIO Priority"),
        ]:
            if b_key not in reg:
                continue
            try:
                val = reg.get(b_key)
                if val is not None:
                    _reg_write_str(pk, name, str(val))
                else:
                    _reg_delete_value(pk, name)
            except Exception as e:
                errors.append(f"{b_key}: {e}")

        if reg.get("DirectXUserGlobal") is not None:
            try:
                _reg_write_str("gpu_pref", "DirectXUserGlobalSettings", reg["DirectXUserGlobal"])
            except Exception as e:
                errors.append(f"DirectXUserGlobal: {e}")

        for exe, val in (reg.get("AppGpuPreferences") or {}).items():
            try:
                if val:
                    _reg_write_str("gpu_pref", exe, val)
                else:
                    _reg_delete_value("gpu_pref", exe)
            except Exception as e:
                errors.append(f"AppGpuPref {exe}: {e}")

        if "nagle" in b:
            import winreg
            for iface, vals in (b.get("nagle") or {}).items():
                try:
                    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, f"{_TCPIP_IFACES_SUBKEY}\\{iface}", 0, winreg.KEY_SET_VALUE) as sk:
                        for vn in ("TcpAckFrequency", "TCPNoDelay"):
                            v = (vals or {}).get(vn)
                            if v is not None:
                                winreg.SetValueEx(sk, vn, 0, winreg.REG_DWORD, int(v))
                            else:
                                try:
                                    winreg.DeleteValue(sk, vn)
                                except OSError:
                                    pass
                except Exception as e:
                    errors.append(f"Nagle {iface}: {e}")

        netsh_b = b.get("netsh_tcp") or {}
        if netsh_b.get("available"):
            try:
                _apply_netsh_tcp_optimal(False, overrides=netsh_b)
            except Exception as e:
                errors.append(f"TCP Stack: {e}")

        nv_backup = b.get("nvidia", {})
        if nv_backup:
            try:
                updates = {}
                for sid_hex, entry in nv_backup.items():
                    sid = int(sid_hex, 16)
                    updates[sid] = None if (entry is None or entry.get("location") != 0) else int(entry["value"])
                _write_nvdrs_updates(updates)
            except Exception as e:
                errors.append(f"NVIDIA NVAPI: {e}")
    else:
        # True Windows & NVIDIA factory defaults
        for key, ac_val, dc_val in [
            ("PROCTHROTTLEMIN", 5, 5),
            ("PROCTHROTTLEMAX", 100, 100),
            ("PERFBOOSTMODE", 2, 2),
            ("PROCFREQMAX", 0, 0),
            ("PROCFREQMAX1", 0, 0),
            ("CPMINCORES", 5, 5),
            ("ASPM", 1, 2),
            ("INTEL_GFX", 1, 1),
            ("WIFI_POWER", 2, 3),
        ]:
            try:
                _set_powercfg_pair(key, ac=ac_val, dc=dc_val)
            except Exception as e:
                low_e = str(e).lower()
                if "access is denied" in low_e or "privilege" in low_e or "không thể" in low_e or not is_admin():
                    errors.append(f"Power {key}: {e}")

        for pk, name, val in [
            ("game_cfg", "GameDVR_Enabled", 1),
            ("game_dvr", "AppCaptureEnabled", 1),
            ("personalize", "EnableTransparency", 1),
            ("mmcss_sys", "NetworkThrottlingIndex", 10),
            ("mmcss_sys", "SystemResponsiveness", 20),
            ("mmcss_games", "GPU Priority", 8),
            ("mmcss_games", "Priority", 2),
            ("prio_ctrl", "Win32PrioritySeparation", 2),
        ]:
            try:
                _reg_write_dword(pk, name, val)
            except Exception as e:
                errors.append(f"{name}: {e}")

        for pk, name, val in [
            ("mmcss_games", "Scheduling Category", "Medium"),
            ("mmcss_games", "SFIO Priority", "Normal"),
        ]:
            try:
                _reg_write_str(pk, name, val)
            except Exception as e:
                errors.append(f"{name}: {e}")

        for pk, name in [
            ("uwp_bg", "GlobalUserDisabled"),
            ("edge_policy", "BackgroundModeEnabled"),
            ("edge_policy", "StartupBoostEnabled"),
            ("chrome_policy", "BackgroundModeEnabled"),
            ("delivery_opt", "DODownloadMode"),
            ("dwm", "OverlayTestMode"),
            ("gfx_drivers", "TdrDelay"),
        ]:
            try:
                _reg_delete_value(pk, name)
            except Exception as e:
                errors.append(f"{name}: {e}")

        try:
            _set_nagle_disabled(_get_active_tcpip_interfaces(), False)
        except Exception as e:
            errors.append(f"Nagle: {e}")

        try:
            _apply_netsh_tcp_optimal(False)
        except Exception as e:
            errors.append(f"TCP Stack: {e}")

        for app in _discover_offload_apps():
            try:
                _reg_delete_value("gpu_pref", app["path"])
            except Exception as e:
                errors.append(f"{app['exe_name']}: {e}")

        nv_ok, _ = _read_nvdrs_raw([0x1057EB71])
        if nv_ok:
            try:
                _write_nvdrs_updates({sid: None for sid in _NVIDIA_PROFILE_KEYS.values()})
            except Exception as e:
                errors.append(f"NVIDIA NVAPI: {e}")

    if not errors and os.path.exists(TUNING_BACKUP_FILE):
        try:
            os.remove(TUNING_BACKUP_FILE)
        except OSError:
            pass

    return {
        "success": len(errors) == 0,
        "need_admin": bool(errors) and not is_admin(),
        "errors": errors,
        "message": (
            "Đã khôi phục toàn bộ cấu hình về mặc định!"
            if not errors
            else "Đã khôi phục một phần (một số mục cần quyền Administrator)."
        ),
        "status": get_system_tuning_status(),
    }


class MuxAutoOptimizeDaemon:
    """Ultra-light background daemon that automatically adapts GPU routing when switching Optimus <-> dGPU-Only."""

    def __init__(self, start_thread: bool = True):
        cfg = load_settings()
        self.lock = threading.Lock()
        self._wake_event = threading.Event()
        self.is_running = True
        self.enabled = bool(cfg.get("auto_mux_optimize", True))
        self.last_dgpu_only = None
        self.last_mode_label = ""
        self.last_action_msg = "Đang theo dõi chuyển đổi card..."
        self.last_switch_str = ""
        self.switch_count = 0
        self._thread = None
        if start_thread:
            self._thread = threading.Thread(target=self._worker, daemon=True)
            self._thread.start()

    def _sync_for_mux(self, mux: dict) -> dict:
        try:
            _ensure_tuning_backup()
        except Exception:
            pass
        dgpu_only = bool(mux.get("dgpu_only_active"))
        igpu_short = mux.get("igpu_short", "iGPU")
        changed_items = 0
        game_fixed = 0

        if dgpu_only:
            conflicts = _find_conflicting_igpu_prefs()
            cleared = 0
            if conflicts:
                cleared = int(_clear_conflicting_igpu_prefs() or 0)
                changed_items += cleared
            if cleared > 0:
                summary = f"Chuyển sang GPU Only: đã tự gỡ {cleared} xung đột iGPU"
            else:
                summary = "Chế độ GPU Only: cấu hình đã tối ưu sạch"
        else:
            apps = _discover_offload_apps()
            for app in apps:
                if not app.get("is_igpu"):
                    try:
                        _reg_write_str("gpu_pref", app["path"], "GpuPreference=1;")
                        changed_items += 1
                    except Exception:
                        pass
            if changed_items > 0:
                summary = f"Chuyển về Optimus: đã tự ép {changed_items} app nền sang {igpu_short}"
            else:
                summary = f"Chế độ Optimus: app nền đã tách {igpu_short} mát máy"

        try:
            for gf in _scan_game_gpu_findings("NVIDIA GPU", mux):
                if gf.get("action_type") == "game_gpu" and gf.get("exe_path"):
                    _reg_write_str("gpu_pref", gf["exe_path"], "GpuPreference=2;")
                    game_fixed += 1
        except Exception:
            pass

        if game_fixed > 0:
            summary += f" (+ khóa {game_fixed} game vào card rời)"

        with self.lock:
            self.last_dgpu_only = dgpu_only
            self.last_mode_label = mux.get("mode_label", "")
            self.last_action_msg = summary
            if changed_items > 0 or game_fixed > 0:
                self.last_switch_str = datetime.datetime.now().strftime("%H:%M:%S")
                self.switch_count += 1
        return {
            "dgpu_only": dgpu_only,
            "changed_items": changed_items,
            "game_fixed": game_fixed,
            "message": summary,
        }

    def _worker(self):
        # Small initial delay so app startup stays instant
        if self._wake_event.wait(timeout=2.0):
            self._wake_event.clear()
        while self.is_running:
            with self.lock:
                enabled = self.enabled
                prev_mode = self.last_dgpu_only

            if not enabled:
                self._wake_event.wait(timeout=None)
                self._wake_event.clear()
                continue

            try:
                mux = _get_display_mux_info()
                if not (mux.get("has_nvidia") and mux.get("has_igpu")):
                    self._wake_event.wait(timeout=30.0)
                    self._wake_event.clear()
                    continue

                cur_dgpu_only = bool(mux.get("dgpu_only_active"))
                if prev_mode is None or cur_dgpu_only != prev_mode:
                    if prev_mode is not None:
                        # Give Windows 1.5s to finish MUX display mode transition
                        if self._wake_event.wait(timeout=1.5):
                            self._wake_event.clear()
                            if not self.is_running:
                                break
                        mux = _get_display_mux_info()
                    self._sync_for_mux(mux)
            except Exception as e:
                print(f"[MuxAutoOptimizeDaemon Warning]: {e}")

            self._wake_event.wait(timeout=5.0)
            self._wake_event.clear()

    def get_status(self) -> dict:
        with self.lock:
            return {
                "enabled": self.enabled,
                "last_mode_label": self.last_mode_label,
                "last_action_msg": self.last_action_msg,
                "last_switch_str": self.last_switch_str,
                "switch_count": self.switch_count,
            }

    def set_enabled(self, enabled: bool) -> dict:
        with self.lock:
            self.enabled = bool(enabled)
            if self.enabled:
                self.last_dgpu_only = None
                self.last_action_msg = "Đang đồng bộ phân luồng GPU..."
            else:
                self.last_action_msg = "Đã tạm tắt tự động tối ưu khi chuyển card"
            save_settings({"auto_mux_optimize": self.enabled})
        self._wake_event.set()
        return self.get_status()

    def stop(self):
        self.is_running = False
        self._wake_event.set()


# Global Auto-MUX adaptive AI daemon
mux_daemon = MuxAutoOptimizeDaemon()


# ==============================================================================
# MODULE 9: AUTO-UPDATER (GITHUB RELEASES)
# ==============================================================================

APP_VERSION = "2.6.0"
GITHUB_REPO = "HuyTran1002/Cleanpc"
GITHUB_RELEASES_API = f"https://api.github.com/repos/{GITHUB_REPO}/releases/latest"
_TRUSTED_UPDATE_HOSTS = {
    "github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
    "github-releases.githubusercontent.com",
}
_app_exit_callback = None


def set_app_exit_callback(cb):
    global _app_exit_callback
    _app_exit_callback = cb


def _parse_semver(ver: str) -> tuple:
    s = str(ver or "").strip().lstrip("vV")
    s = re.split(r"[-+]", s, maxsplit=1)[0]
    nums = []
    for part in s.split(".")[:3]:
        m = re.match(r"(\d+)", part.strip())
        nums.append(int(m.group(1)) if m else 0)
    while len(nums) < 3:
        nums.append(0)
    return tuple(nums)


def _is_trusted_update_url(url: str) -> bool:
    import urllib.parse
    try:
        parsed = urllib.parse.urlparse(str(url or "").strip())
        host = (parsed.hostname or "").lower()
        return parsed.scheme == "https" and (host in _TRUSTED_UPDATE_HOSTS or host.endswith(".githubusercontent.com"))
    except Exception:
        return False


def check_for_update(timeout: float = 5.0) -> dict:
    """Check GitHub Releases for a newer CleanPC Master build without blocking startup."""
    import urllib.request
    import urllib.error

    base = {
        "available": False,
        "current_version": APP_VERSION,
        "latest_version": APP_VERSION,
        "download_url": "",
        "release_url": f"https://github.com/{GITHUB_REPO}/releases",
        "notes": "",
        "asset_size": 0,
        "is_frozen": bool(getattr(sys, "frozen", False)),
        "status": "up_to_date",
        "message": f"Bạn đang dùng phiên bản mới nhất (v{APP_VERSION}).",
    }
    req = urllib.request.Request(
        GITHUB_RELEASES_API,
        headers={
            "User-Agent": f"CleanPC-Master/{APP_VERSION}",
            "Accept": "application/vnd.github+json",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="replace"))
    except urllib.error.HTTPError as e:
        if e.code == 404:
            base["status"] = "no_release"
            base["message"] = "Chưa có bản phát hành mới trên GitHub Releases."
            return base
        base["status"] = "offline"
        base["message"] = f"Không thể kiểm tra cập nhật (HTTP {e.code})."
        return base
    except Exception:
        base["status"] = "offline"
        base["message"] = "Không thể kết nối máy chủ cập nhật."
        return base

    tag = str(data.get("tag_name") or "").strip()
    latest_ver = tag.lstrip("vV") or APP_VERSION
    notes = str(data.get("body") or "").strip()
    if len(notes) > 400:
        notes = notes[:397].rstrip() + "..."
    html_url = str(data.get("html_url") or base["release_url"])

    dl_url = ""
    asset_size = 0
    assets = data.get("assets") or []
    preferred = next(
        (a for a in assets if str(a.get("name") or "").lower() == "cleanpc_master.exe"),
        None,
    )
    if preferred is None:
        preferred = next(
            (a for a in assets if str(a.get("name") or "").lower().endswith(".exe")),
            None,
        )
    if preferred:
        dl_url = str(preferred.get("browser_download_url") or "")
        asset_size = int(preferred.get("size") or 0)

    available = _parse_semver(latest_ver) > _parse_semver(APP_VERSION)
    base.update({
        "available": available,
        "latest_version": latest_ver,
        "download_url": dl_url,
        "release_url": html_url,
        "notes": notes,
        "asset_size": asset_size,
        "status": "update_available" if available else "up_to_date",
        "message": (
            f"Có phiên bản mới v{latest_ver} (hiện tại v{APP_VERSION})."
            if available
            else f"Bạn đang dùng phiên bản mới nhất (v{APP_VERSION})."
        ),
    })
    return base


def apply_app_update(download_url: str = "", target_version: str = "") -> dict:
    """Download verified .exe, launch detached updater script, close running app, and relaunch new version."""
    import urllib.request

    if not getattr(sys, "frozen", False):
        return {
            "success": False,
            "error": "Tính năng tự cập nhật .exe chỉ hoạt động trên bản đóng gói CleanPC_Master.exe (hiện đang chạy từ mã nguồn Python).",
        }

    url = str(download_url or "").strip()
    ver = str(target_version or "").strip()
    if not url:
        info = check_for_update()
        if not info.get("available"):
            return {"success": False, "error": info.get("message") or "Không có bản cập nhật mới."}
        url = info.get("download_url", "")
        ver = info.get("latest_version", "")

    if not url or not _is_trusted_update_url(url):
        return {"success": False, "error": "Nguồn tải cập nhật không hợp lệ hoặc không an toàn."}

    current_exe = os.path.abspath(sys.executable)
    update_dir = os.path.join(CONFIG_DIR, "update")
    os.makedirs(update_dir, exist_ok=True)
    new_exe = os.path.join(update_dir, "CleanPC_Master_new.exe")
    bat_path = os.path.join(update_dir, "do_update.bat")

    try:
        req = urllib.request.Request(url, headers={"User-Agent": f"CleanPC-Master/{APP_VERSION}"})
        with urllib.request.urlopen(req, timeout=60) as resp, open(new_exe, "wb") as out:
            while True:
                chunk = resp.read(256 * 1024)
                if not chunk:
                    break
                out.write(chunk)

        size = os.path.getsize(new_exe)
        with open(new_exe, "rb") as f:
            magic = f.read(2)
        if size < 5 * 1024 * 1024 or magic != b"MZ":
            try:
                os.remove(new_exe)
            except OSError:
                pass
            return {"success": False, "error": "Tệp cập nhật tải về không hợp lệ hoặc bị hỏng."}

        exe_name = os.path.basename(current_exe)
        bat_content = (
            "@echo off\r\n"
            "timeout /t 2 /nobreak >nul\r\n"
            f'taskkill /F /IM "{exe_name}" >nul 2>&1\r\n'
            "for /L %%i in (1,1,15) do (\r\n"
            f'  move /Y "{new_exe}" "{current_exe}" >nul 2>&1 && goto launched\r\n'
            "  timeout /t 1 /nobreak >nul\r\n"
            ")\r\n"
            ":launched\r\n"
            f'start "" "{current_exe}"\r\n'
            '(goto) 2>nul & del "%~f0"\r\n'
        )
        with open(bat_path, "w", encoding="utf-8") as bf:
            bf.write(bat_content)

        flags = (
            getattr(subprocess, "DETACHED_PROCESS", 0x00000008)
            | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0x00000200)
            | getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
        )
        subprocess.Popen(["cmd.exe", "/c", bat_path], creationflags=flags, close_fds=True)

        def _trigger_exit():
            if callable(_app_exit_callback):
                try:
                    _app_exit_callback()
                    return
                except Exception:
                    pass
            try:
                mux_daemon.stop()
            except Exception:
                pass
            try:
                memory_daemon.stop()
            except Exception:
                pass
            os._exit(0)

        threading.Timer(0.8, _trigger_exit).start()
        return {
            "success": True,
            "message": f"Đã tải xong bản {ver or 'mới'}! App sẽ tự đóng và mở lại phiên bản mới ngay...",
        }
    except Exception as e:
        try:
            if os.path.exists(new_exe):
                os.remove(new_exe)
        except OSError:
            pass
        return {"success": False, "error": f"Lỗi khi tải bản cập nhật: {e}"}



