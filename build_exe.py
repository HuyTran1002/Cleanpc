"""
build_exe.py - Automated Single-File EXE Builder for CleanPC Master
Builds a standalone, single-file executable with embedded assets, WebView2 GUI,
Windows UAC elevation, and zero external dependencies.
"""

import os
import re
import sys
import shutil
import subprocess

if sys.platform == "win32":
    try:
        sys.stdout.reconfigure(encoding='utf-8', errors='replace')
        sys.stderr.reconfigure(encoding='utf-8', errors='replace')
    except Exception:
        pass

BASE_DIR = os.path.dirname(os.path.abspath(__file__))


def _write_version_file(base_dir: str) -> tuple:
    """Read APP_VERSION from cleaner_core.py and write PyInstaller VSVersionInfo under build/."""
    ver_str = "2.6.0"
    core_path = os.path.join(base_dir, "cleaner_core.py")
    try:
        with open(core_path, "r", encoding="utf-8", errors="ignore") as f:
            m = re.search(r'APP_VERSION\s*=\s*["\']([^"\']+)["\']', f.read())
            if m:
                ver_str = m.group(1).strip().lstrip("vV")
    except OSError:
        pass

    parts = []
    for p in ver_str.split(".")[:3]:
        mp = re.match(r"(\d+)", p.strip())
        parts.append(int(mp.group(1)) if mp else 0)
    while len(parts) < 3:
        parts.append(0)
    ver_tuple = (parts[0], parts[1], parts[2], 0)
    ver_quad = f"{parts[0]}.{parts[1]}.{parts[2]}.0"

    build_dir = os.path.join(base_dir, "build")
    os.makedirs(build_dir, exist_ok=True)
    vf_path = os.path.join(build_dir, "version_info.txt")

    content = f"""VSVersionInfo(
  ffi=FixedFileInfo(
    filevers={ver_tuple},
    prodvers={ver_tuple},
    mask=0x3f,
    flags=0x0,
    OS=0x40004,
    fileType=0x1,
    subtype=0x0,
    date=(0, 0)
  ),
  kids=[
    StringFileInfo([
      StringTable(
        u'040904B0',
        [
          StringStruct(u'CompanyName', u'CleanPC Master'),
          StringStruct(u'FileDescription', u'CleanPC Master - AI PC Optimizer & Cleaner'),
          StringStruct(u'FileVersion', u'{ver_quad}'),
          StringStruct(u'InternalName', u'CleanPC_Master'),
          StringStruct(u'LegalCopyright', u'Copyright (C) 2027 CleanPC Master'),
          StringStruct(u'OriginalFilename', u'CleanPC_Master.exe'),
          StringStruct(u'ProductName', u'CleanPC Master'),
          StringStruct(u'ProductVersion', u'{ver_quad}')
        ]
      )
    ]),
    VarFileInfo([VarStruct(u'Translation', [1033, 1200])])
  ]
)
"""
    with open(vf_path, "w", encoding="utf-8") as vf:
        vf.write(content)
    return ver_quad, vf_path

def build():
    print("=" * 65)
    print("🚀 Bắt đầu quá trình đóng gói CleanPC Master thành 1 file .EXE duy nhất")
    print("=" * 65)

    os.chdir(BASE_DIR)

    target_name = "CleanPC_Master"
    flags = subprocess.CREATE_NO_WINDOW if hasattr(subprocess, 'CREATE_NO_WINDOW') else 0x08000000

    # 1. Close any running instances so the target exe is unlocked
    print("🔍 Đang kiểm tra và đóng các tiến trình CleanPC Master đang chạy...")
    for proc_pattern in ["CleanPC_Master.exe", "CleanPC_Master_v1.1.exe", "CleanPC_Master_v1.2.exe"]:
        subprocess.run(f'taskkill /F /IM "{proc_pattern}" /T', shell=True, capture_output=True, creationflags=flags)

    import time
    time.sleep(1.0)

    # 2. Clean up obsolete versioned exes and spec files
    for old_file in ["CleanPC_Master_v1.1.spec", "CleanPC_Master_v1.2.spec"]:
        p = os.path.join(BASE_DIR, old_file)
        if os.path.exists(p):
            try:
                os.remove(p)
            except Exception:
                pass

    for old_exe in ["CleanPC_Master_v1.1.exe", "CleanPC_Master_v1.2.exe"]:
        p = os.path.join(BASE_DIR, "dist", old_exe)
        if os.path.exists(p):
            try:
                os.remove(p)
            except Exception:
                pass

    spec_file = f"{target_name}.spec"
    if os.path.exists(spec_file):
        try:
            os.remove(spec_file)
        except Exception:
            pass

    icon_path = os.path.join(BASE_DIR, "app.ico")
    app_ver, version_file = _write_version_file(BASE_DIR)
    print(f"🏷️  Nhúng Windows VersionInfo: {app_ver} ({version_file})")
    cmd = [
        sys.executable, "-m", "PyInstaller",
        "--name", target_name,
        "--onefile",
        "--noconsole",
        "--uac-admin",
        f"--icon={icon_path}",
        f"--version-file={version_file}",
        "--add-data", f"web{os.pathsep}web",
        "--add-data", f"app.ico{os.pathsep}.",
        "--hidden-import", "clr_loader",
        "--hidden-import", "pythonnet",
        "--hidden-import", "bottle",
        "--hidden-import", "webview",
        "--hidden-import", "cleaner_core",
        "--hidden-import", "app",
        "--hidden-import", "pystray",
        "--hidden-import", "pystray._win32",
        "--hidden-import", "PIL",
        "--hidden-import", "PIL.Image",
        "--hidden-import", "PIL.ImageDraw",
        "--hidden-import", "PIL.ImageFont",
        "--hidden-import", "six",
        "--clean",
        "desktop.py"
    ]

    print("\n📦 Đang thực thi lệnh đóng gói PyInstaller...")
    print(" ".join(cmd))
    print("-" * 65)

    res = subprocess.run(cmd)

    if res.returncode == 0:
        exe_path = os.path.join(BASE_DIR, "dist", f"{target_name}.exe")
        if os.path.exists(exe_path):
            size_mb = os.path.getsize(exe_path) / (1024 * 1024)
            print("=" * 65)
            print("🎉 ĐÓNG GÓI THÀNH CÔNG RỰC RỠ!")
            print(f"📁 Tệp thực thi chuẩn: {exe_path}")
            print(f"📊 Dung lượng tệp: {size_mb:.2f} MB (Hoàn toàn Portable - 1 File duy nhất)")
            print("🔒 Tự động yêu cầu quyền Administrator khi mở (để mở khóa toàn quyền S.M.A.R.T, TRIM & Mem Reduct)")

            # Auto sync startup paths
            try:
                import cleaner_core
                cleaner_core.sync_autostart_target()
                print("🔄 Đã đồng bộ đường dẫn khởi động cùng Windows sang CleanPC_Master.exe mới nhất!")
            except Exception as e:
                print(f"⚠️ Lưu ý về autostart: {e}")

            print("=" * 65)
            return True

    print("\n❌ Có lỗi xảy ra trong quá trình đóng gói. Vui lòng kiểm tra log bên trên.")
    return False

if __name__ == "__main__":
    success = build()
    sys.exit(0 if success else 1)
