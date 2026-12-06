"""
utils/compat.py
NextSAST v7.1 — 크로스플랫폼 호환성 유틸리티

Windows / macOS / Linux 공통 동작 보장.
"""
from __future__ import annotations
import os, sys, platform, subprocess, logging
from pathlib import Path
from typing import List, Optional

logger = logging.getLogger(__name__)

IS_WINDOWS = sys.platform.startswith("win")
IS_MACOS   = sys.platform == "darwin"
IS_LINUX   = sys.platform.startswith("linux")
PLATFORM   = platform.system()


def get_temp_dir() -> Path:
    import tempfile
    return Path(tempfile.gettempdir())


def get_data_dir(app_name: str = "nextsast") -> Path:
    if IS_WINDOWS:
        base = Path(os.environ.get("APPDATA", "C:/ProgramData"))
    elif IS_MACOS:
        base = Path.home() / "Library" / "Application Support"
    else:
        base = Path.home() / ".local" / "share"
    p = base / app_name
    p.mkdir(parents=True, exist_ok=True)
    return p


def get_python_cmd() -> str:
    for cmd in (sys.executable, "python3", "python"):
        try:
            r = subprocess.run([cmd, "--version"], capture_output=True, timeout=5)
            if r.returncode == 0:
                return cmd
        except (FileNotFoundError, subprocess.TimeoutExpired):
            pass
    return sys.executable


def safe_process_list() -> List[dict]:
    try:
        import psutil
        return [
            {"pid": p.pid, "name": p.name(),
             "cpu": p.cpu_percent(), "mem": p.memory_percent()}
            for p in psutil.process_iter(["pid","name","cpu_percent","memory_percent"])
        ]
    except ImportError:
        pass
    procs = []
    try:
        if IS_WINDOWS:
            out = subprocess.check_output(
                ["tasklist", "/FO", "CSV"], encoding="utf-8", errors="replace", timeout=10
            )
            for line in out.strip().split("\n")[1:]:
                parts = line.strip('"').split('","')
                if len(parts) >= 2:
                    procs.append({"name": parts[0], "pid": parts[1], "cpu": 0, "mem": 0})
        else:
            out = subprocess.check_output(
                ["ps", "aux"], encoding="utf-8", errors="replace", timeout=10
            )
            for line in out.strip().split("\n")[1:]:
                parts = line.split()
                if len(parts) >= 11:
                    procs.append({
                        "pid": parts[1], "name": parts[10].split("/")[-1],
                        "cpu": parts[2], "mem": parts[3]
                    })
    except Exception as e:
        logger.debug("[compat] 프로세스 목록: %s", e)
    return procs


def safe_network_connections() -> List[dict]:
    try:
        import psutil
        return [
            {"pid": c.pid, "laddr": str(c.laddr), "raddr": str(c.raddr), "status": c.status}
            for c in psutil.net_connections(kind="inet") if c.raddr
        ]
    except ImportError:
        pass
    conns = []
    try:
        if IS_WINDOWS:
            out = subprocess.check_output(
                ["netstat", "-ano"], encoding="utf-8", errors="replace", timeout=10
            )
        else:
            cmd = ["ss", "-tunp"] if IS_LINUX else ["netstat", "-an"]
            out = subprocess.check_output(cmd, encoding="utf-8", errors="replace", timeout=10)
        for line in out.split("\n")[2:]:
            parts = line.split()
            if len(parts) >= 4:
                conns.append({"raw": line.strip()[:80]})
    except Exception as e:
        logger.debug("[compat] 네트워크: %s", e)
    return conns


def safe_hash_file(filepath: str, algo: str = "sha256") -> Optional[str]:
    import hashlib
    h = hashlib.new(algo)
    try:
        with open(filepath, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                h.update(chunk)
        return h.hexdigest()
    except Exception as e:
        logger.debug("[compat] 해시 오류 %s: %s", filepath, e)
        return None


def get_autorun_locations() -> List[str]:
    if IS_WINDOWS:
        return [
            r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
            r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
            os.path.expandvars(r"%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup"),
        ]
    elif IS_MACOS:
        return [
            str(Path.home() / "Library/LaunchAgents"),
            "/Library/LaunchAgents",
            "/Library/LaunchDaemons",
        ]
    else:
        return [
            str(Path.home() / ".config/autostart"),
            "/etc/init.d",
            "/etc/systemd/system",
            "/etc/cron.d",
            str(Path.home() / ".bashrc"),
            str(Path.home() / ".profile"),
        ]


def get_system_info() -> dict:
    return {
        "platform":   PLATFORM,
        "is_windows": IS_WINDOWS,
        "is_macos":   IS_MACOS,
        "is_linux":   IS_LINUX,
        "python":     sys.version.split()[0],
        "arch":       platform.machine(),
        "hostname":   platform.node(),
        "python_cmd": get_python_cmd(),
    }
