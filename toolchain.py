"""Paths and settings shared by the check scripts."""
import os
from pathlib import Path

ROOT = Path(__file__).resolve().parent
TOOLS = Path(os.environ.get("QUIC_TOOLS", ROOT / ".tools"))  # shared by several checkouts
RATTLE = TOOLS / "rattle-x86_64-windows"
LIBS = "core,os,access,heap,global,alloc,std"
WORK = ROOT / ".work"
