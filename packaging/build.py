"""Construit les exécutables PC de NetCrawler dans dist/.

    python packaging/build.py            # archive portable + exécutable de l'OS courant
    python packaging/build.py --pyz      # archive portable seulement

- dist/netcrawler.pyz : un seul fichier, lancé par Python 3.9+ (Linux : chmod +x puis ./netcrawler.pyz ;
  Windows : python netcrawler.pyz). Aucune dépendance obligatoire.
- dist/NetCrawler.exe (Windows) ou dist/netcrawler-linux-<arch> (Linux) : exécutable autonome PyInstaller,
  Python et psutil inclus. PyInstaller ne compile pas d'un OS vers un autre : lancer ce script sur chaque OS
  (ou utiliser le workflow GitHub Actions .github/workflows/build.yml).
"""
from __future__ import annotations

import os
import platform
import shutil
import subprocess
import sys
import tempfile
import zipapp

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DIST = os.path.join(ROOT, "dist")
PKG = os.path.join(ROOT, "netcrawler")
sys.path.insert(0, ROOT)
from netcrawler import __version__  # noqa: E402


def _ignore(_d: str, names: list) -> list:
    return [n for n in names if n == "__pycache__" or n.endswith((".pyc", ".pyo"))]


def build_pyz() -> str:
    """Archive zipapp exécutable (shebang python3)."""
    with tempfile.TemporaryDirectory() as tmp:
        shutil.copytree(PKG, os.path.join(tmp, "netcrawler"), ignore=_ignore)
        with open(os.path.join(tmp, "__main__.py"), "w", encoding="utf-8") as f:
            f.write("from netcrawler.cli import main\n\nmain()\n")
        out = os.path.join(DIST, "netcrawler.pyz")
        zipapp.create_archive(tmp, out, interpreter="/usr/bin/env python3", compressed=True)
    if os.name != "nt":
        os.chmod(out, 0o755)
    return out


def make_icon(path: str) -> bool:
    """Logo NetCrawler (trois nœuds reliés) en .ico multi-tailles, si Pillow est disponible."""
    try:
        from PIL import Image, ImageDraw  # type: ignore
    except ImportError:
        return False
    s = 256
    img = Image.new("RGBA", (s, s), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    d.rounded_rectangle((8, 8, s - 8, s - 8), radius=56, fill=(14, 22, 38, 255))
    top, left, right = (128, 70), (66, 188), (190, 188)
    for a, b in ((top, left), (top, right), (left, right)):
        d.line((a, b), fill=(34, 211, 238, 255), width=14)
    for (x, y), c in ((top, (34, 211, 238)), (left, (167, 139, 250)), (right, (52, 211, 153))):
        d.ellipse((x - 26, y - 26, x + 26, y + 26), fill=c + (255,))
    img.save(path, sizes=[(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)])
    return True


def build_native() -> str:
    """Exécutable autonome PyInstaller pour l'OS courant."""
    is_win = os.name == "nt"
    arch = platform.machine().lower().replace("amd64", "x86_64")
    name = "NetCrawler" if is_win else f"netcrawler-linux-{arch}" if sys.platform.startswith("linux") else \
        f"netcrawler-{sys.platform}-{arch}"
    work = os.path.join(ROOT, "build", "pyinstaller")
    os.makedirs(work, exist_ok=True)
    sep = ";" if is_win else ":"
    args = [
        sys.executable, "-m", "PyInstaller", os.path.join(ROOT, "run.py"),
        "--onefile", "--console", "--noconfirm", "--clean", "--name", name,
        "--distpath", DIST, "--workpath", work, "--specpath", work,
        "--add-data", f"{os.path.join(PKG, 'web', 'static')}{sep}netcrawler/web/static",
        # Le module Android ne sert que dans l'application mobile ; scapy/bleak/FastAPI restent optionnels
        "--exclude-module", "netcrawler.collectors.android", "--exclude-module", "tkinter",
    ]
    icon = os.path.join(work, "netcrawler.ico")
    if make_icon(icon):
        args += ["--icon", icon]
    if is_win:
        args += ["--version-file", _win_version(work)]
    subprocess.run(args, check=True)
    return os.path.join(DIST, name + (".exe" if is_win else ""))


def _win_version(work: str) -> str:
    """Métadonnées affichées dans Propriétés > Détails de l'exécutable Windows."""
    v = tuple(int(x) for x in (__version__.split(".") + ["0", "0", "0"])[:4])
    path = os.path.join(work, "version.txt")
    with open(path, "w", encoding="utf-8") as f:
        f.write(f"""VSVersionInfo(
  ffi=FixedFileInfo(filevers={v}, prodvers={v}, mask=0x3f, flags=0x0, OS=0x40004, fileType=0x1, subtype=0x0),
  kids=[StringFileInfo([StringTable('040C04B0', [
    StringStruct('FileDescription', 'NetCrawler - cartographie réseau'),
    StringStruct('ProductName', 'NetCrawler'),
    StringStruct('FileVersion', '{__version__}'),
    StringStruct('ProductVersion', '{__version__}'),
    StringStruct('OriginalFilename', 'NetCrawler.exe')])]),
    VarFileInfo([VarStruct('Translation', [0x040C, 1200])])])
""")
    return path


def main() -> None:
    os.makedirs(DIST, exist_ok=True)
    print("Archive portable :", build_pyz())
    if "--pyz" not in sys.argv:
        print("Exécutable :", build_native())


if __name__ == "__main__":
    main()
