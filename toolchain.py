"""Paths and settings shared by the check scripts."""
import os
from pathlib import Path

ROOT = Path(__file__).resolve().parent
TOOLS = Path(os.environ.get("QUIC_TOOLS", ROOT / ".tools"))  # shared by several checkouts
RATTLE = TOOLS / "rattle-x86_64-windows"
LIBS = "core,os,access,heap,global,alloc,std"
WORK = ROOT / ".work"


def blood_cache(folder):
    """Environment for a build that starts without anything built. Fetched packages stay in their usual place."""
    packages = os.environ.get("BLOOD_PKG_CACHE") or Path(os.environ["LOCALAPPDATA"], "blood/cache/v1/pkgs")
    return dict(os.environ, BLOOD_CACHE_DIR=str(folder), BLOOD_PKG_CACHE=str(packages))
