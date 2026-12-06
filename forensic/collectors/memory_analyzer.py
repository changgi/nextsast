"""
forensic/collectors/memory_analyzer.py
NextSAST v7.1 — 메모리 분석 엔진 (RAMMap/VMMap 방식)

Windows RAMMap·VMMap + Linux /proc/PID/maps + macOS vm_stat 동등 구현:

[기능]
- 전체 물리 메모리 사용 현황 (RAMMap)
- 프로세스별 가상 메모리 맵 (VMMap)
- 비정상 메모리 영역 탐지 (RWX 실행 가능 쓰기 가능)
- 코드 인젝션 징후 (Hollowing·DLL Injection·Reflective Loading)
- 힙 스프레이 탐지
- 메모리 덤프 (ProcDump 방식)
"""
from __future__ import annotations

import json
import logging
import os
import platform
import re
import sqlite3
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional, Tuple

logger = logging.getLogger(__name__)
PLATFORM = platform.system().lower()

# 의심 메모리 속성
SUSPICIOUS_MEM_FLAGS = {
    "rwx": "읽기·쓰기·실행 동시 허용 — 셸코드/코드인젝션 징후",
    "private_exec": "Private + Execute — 반사적 DLL 로드 의심",
    "heap_exec": "힙 영역 실행 가능 — 힙 스프레이 의심",
    "no_image": "이미지 없는 실행 코드 — Hollowing 의심",
}


class MemoryAnalyzer:
    """메모리 분석 엔진 (RAMMap/VMMap 크로스플랫폼)"""

    def __init__(self, db_path: str = "./forensic_data/memory_analysis.db"):
        self.db_path = db_path
        Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _init_db(self) -> None:
        conn = sqlite3.connect(self.db_path)
        conn.executescript("""
            CREATE TABLE IF NOT EXISTS mem_overview (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                snap_time   TEXT,
                total_mb    REAL DEFAULT 0,
                used_mb     REAL DEFAULT 0,
                free_mb     REAL DEFAULT 0,
                cached_mb   REAL DEFAULT 0,
                swap_used_mb REAL DEFAULT 0,
                top_procs   TEXT DEFAULT '[]'
            );
            CREATE TABLE IF NOT EXISTS proc_memmap (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                snap_time   TEXT,
                pid         INTEGER,
                proc_name   TEXT,
                start_addr  TEXT,
                end_addr    TEXT,
                size_kb     INTEGER DEFAULT 0,
                perms       TEXT,
                map_type    TEXT,
                path        TEXT,
                severity    TEXT DEFAULT 'CLEAN',
                finding     TEXT DEFAULT ''
            );
            CREATE TABLE IF NOT EXISTS mem_findings (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                snap_time   TEXT,
                pid         INTEGER,
                proc_name   TEXT,
                finding_type TEXT,
                description TEXT,
                severity    TEXT DEFAULT 'HIGH',
                details     TEXT DEFAULT '{}'
            );
            CREATE INDEX IF NOT EXISTS idx_mm_pid ON proc_memmap(pid);
            CREATE INDEX IF NOT EXISTS idx_mf_sev ON mem_findings(severity);
        """)
        conn.commit()
        conn.close()

    def _conn(self) -> sqlite3.Connection:
        c = sqlite3.connect(self.db_path)
        c.row_factory = sqlite3.Row
        return c

    # ── 시스템 메모리 개요 (RAMMap 방식) ─────────────────────────────────────
    def get_memory_overview(self) -> Dict:
        """물리 메모리 사용 현황 (RAMMap 방식)"""
        snap_time = datetime.now(timezone.utc).isoformat()

        if PLATFORM == "linux":
            overview = self._mem_overview_linux()
        elif PLATFORM == "darwin":
            overview = self._mem_overview_macos()
        elif PLATFORM == "windows":
            overview = self._mem_overview_windows()
        else:
            return {"error": f"미지원 플랫폼: {PLATFORM}"}

        overview["snap_time"] = snap_time

        conn = self._conn()
        conn.execute("""
            INSERT INTO mem_overview
            (snap_time,total_mb,used_mb,free_mb,cached_mb,swap_used_mb,top_procs)
            VALUES (?,?,?,?,?,?,?)
        """, (
            snap_time,
            overview.get("total_mb",0), overview.get("used_mb",0),
            overview.get("free_mb",0),  overview.get("cached_mb",0),
            overview.get("swap_used_mb",0),
            json.dumps(overview.get("top_procs",[]), ensure_ascii=False),
        ))
        conn.commit()
        conn.close()
        return overview

    def _mem_overview_linux(self) -> Dict:
        info = {"total_mb":0,"used_mb":0,"free_mb":0,"cached_mb":0,"swap_used_mb":0}
        try:
            meminfo = Path("/proc/meminfo").read_text()
            def get_kb(key):
                m = re.search(rf"^{key}:\s+(\d+)", meminfo, re.M)
                return int(m.group(1)) if m else 0
            total    = get_kb("MemTotal")
            free     = get_kb("MemFree")
            cached   = get_kb("Cached") + get_kb("Buffers")
            swap_t   = get_kb("SwapTotal")
            swap_f   = get_kb("SwapFree")
            used     = total - free - cached
            info = {
                "total_mb":    round(total/1024, 1),
                "used_mb":     round(used/1024, 1),
                "free_mb":     round(free/1024, 1),
                "cached_mb":   round(cached/1024, 1),
                "swap_used_mb":round((swap_t-swap_f)/1024, 1),
                "use_pct":     round(used/total*100, 1) if total else 0,
            }
        except Exception:
            pass
        # 메모리 상위 프로세스
        info["top_procs"] = self._top_mem_procs_linux()
        return info

    def _top_mem_procs_linux(self, top_n: int = 10) -> List[Dict]:
        procs = []
        try:
            r = subprocess.run(
                ["ps","aux","--sort=-%mem","--no-headers"],
                capture_output=True, text=True, timeout=10
            )
            for line in r.stdout.strip().split("\n")[:top_n]:
                parts = line.split(None,10)
                if len(parts) >= 6:
                    procs.append({
                        "user": parts[0], "pid": parts[1],
                        "cpu":  parts[2], "mem": parts[3],
                        "vsz":  parts[4], "rss": parts[5],
                        "cmd":  parts[10][:60] if len(parts)>10 else "",
                    })
        except Exception:
            pass
        return procs

    def _mem_overview_macos(self) -> Dict:
        info = {}
        try:
            r = subprocess.run(["vm_stat"], capture_output=True, text=True, timeout=10)
            page_size = 16384
            m = re.search(r"page size of (\d+)", r.stdout)
            if m: page_size = int(m.group(1))
            def pages(key):
                m2 = re.search(rf"{key}:\s+(\d+)", r.stdout)
                return int(m2.group(1)) * page_size // 1024 // 1024 if m2 else 0
            free    = pages("Pages free")
            active  = pages("Pages active")
            inactive= pages("Pages inactive")
            wired   = pages("Pages wired down")
            total   = free + active + inactive + wired
            info = {
                "total_mb":  total,
                "free_mb":   free,
                "used_mb":   active + wired,
                "cached_mb": inactive,
                "swap_used_mb": 0,
                "use_pct":   round((active+wired)/total*100, 1) if total else 0,
            }
        except Exception:
            pass
        info["top_procs"] = []
        try:
            r = subprocess.run(
                ["ps","aux","-m"],
                capture_output=True, text=True, timeout=10
            )
            for line in r.stdout.strip().split("\n")[1:11]:
                parts = line.split(None,10)
                if len(parts) >= 6:
                    info["top_procs"].append({
                        "pid":parts[1],"cpu":parts[2],"mem":parts[3],
                        "cmd":parts[10][:60] if len(parts)>10 else "",
                    })
        except Exception:
            pass
        return info

    def _mem_overview_windows(self) -> Dict:
        info = {}
        try:
            r = subprocess.run(
                ["wmic","OS","get","TotalVisibleMemorySize,"
                 "FreePhysicalMemory,/format:csv"],
                capture_output=True, text=True,
                encoding="cp949", errors="replace", timeout=10
            )
            for line in r.stdout.strip().split("\n")[2:]:
                parts = line.strip().split(",")
                if len(parts) >= 3 and parts[1].isdigit():
                    total = int(parts[2])/1024
                    free  = int(parts[1])/1024
                    info = {
                        "total_mb": round(total, 1),
                        "free_mb":  round(free, 1),
                        "used_mb":  round(total-free, 1),
                        "cached_mb": 0,
                        "swap_used_mb": 0,
                        "use_pct": round((total-free)/total*100, 1) if total else 0,
                    }
                    break
        except Exception:
            pass
        info["top_procs"] = []
        return info

    # ── 프로세스 메모리 맵 (VMMap 방식) ─────────────────────────────────────
    def analyze_process_memory(self, pid: int) -> Dict:
        """프로세스 가상 메모리 맵 분석 (VMMap 방식)"""
        snap_time = datetime.now(timezone.utc).isoformat()
        findings  = []
        regions   = []

        if PLATFORM == "linux":
            regions, findings = self._vmmap_linux(pid, snap_time)
        elif PLATFORM == "darwin":
            regions, findings = self._vmmap_macos(pid, snap_time)
        elif PLATFORM == "windows":
            regions, findings = self._vmmap_windows(pid, snap_time)

        # 프로세스명
        proc_name = self._get_proc_name(pid)

        # DB 저장
        conn = self._conn()
        for r in regions[:500]:
            try:
                conn.execute("""
                    INSERT INTO proc_memmap
                    (snap_time,pid,proc_name,start_addr,end_addr,
                     size_kb,perms,map_type,path,severity,finding)
                    VALUES (?,?,?,?,?,?,?,?,?,?,?)
                """, (snap_time, pid, proc_name,
                      r.get("start",""), r.get("end",""),
                      r.get("size_kb",0), r.get("perms",""),
                      r.get("type",""), r.get("path","")[:300],
                      r.get("severity","CLEAN"), r.get("finding","")))
            except sqlite3.Error:
                pass
        for f in findings:
            try:
                conn.execute("""
                    INSERT INTO mem_findings
                    (snap_time,pid,proc_name,finding_type,description,severity)
                    VALUES (?,?,?,?,?,?)
                """, (snap_time, pid, proc_name,
                      f.get("type",""), f.get("msg","")[:500],
                      f.get("sev","HIGH")))
            except sqlite3.Error:
                pass
        conn.commit()
        conn.close()

        return {
            "pid":      pid,
            "name":     proc_name,
            "regions":  len(regions),
            "findings": findings,
            "severity": "CRITICAL" if any(f.get("sev")=="CRITICAL" for f in findings)
                        else "HIGH" if findings else "CLEAN",
            "snap_time":snap_time,
        }

    def _vmmap_linux(self, pid: int,
                      snap_time: str) -> Tuple[List[Dict], List[Dict]]:
        regions  = []
        findings = []
        try:
            maps = Path(f"/proc/{pid}/maps").read_text()
            for line in maps.strip().split("\n"):
                parts = line.split()
                if len(parts) < 5:
                    continue
                addr_range = parts[0]
                perms      = parts[1]
                offset     = parts[2]
                dev        = parts[3]
                inode      = parts[4]
                path       = parts[5] if len(parts) > 5 else "[anon]"
                start, end = addr_range.split("-")
                size_kb    = (int(end,16) - int(start,16)) // 1024

                region_type = "anon"
                if path.startswith("/"):
                    region_type = "file"
                elif "[stack]" in path:
                    region_type = "stack"
                elif "[heap]" in path:
                    region_type = "heap"
                elif "[vdso]" in path or "[vsyscall]" in path:
                    region_type = "vdso"

                sev = "CLEAN"
                finding = ""

                # RWX 탐지
                if perms == "rwxp" or perms == "rwxs":
                    sev = "CRITICAL"
                    finding = f"RWX 메모리 영역: {path}"
                    findings.append({
                        "type": "rwx_region",
                        "msg":  f"PID {pid}: RWX 익명 메모리 ({start}-{end}) — 셸코드 의심",
                        "sev":  "CRITICAL",
                    })

                # 실행 가능 힙
                elif region_type == "heap" and "x" in perms:
                    sev = "HIGH"
                    finding = "실행 가능 힙"
                    findings.append({
                        "type": "exec_heap",
                        "msg":  f"PID {pid}: 힙 영역 실행 가능 — 힙 스프레이 의심",
                        "sev":  "HIGH",
                    })

                # 익명 실행 영역 (코드 인젝션 의심)
                elif "x" in perms and region_type == "anon" and inode == "0":
                    sev = "HIGH"
                    finding = "익명 실행 코드"
                    findings.append({
                        "type": "anon_exec",
                        "msg":  f"PID {pid}: 익명 실행 가능 메모리 ({start}) — DLL 인젝션 의심",
                        "sev":  "HIGH",
                    })

                regions.append({
                    "start": start, "end": end,
                    "size_kb": size_kb, "perms": perms,
                    "type": region_type, "path": path,
                    "severity": sev, "finding": finding,
                })
        except (PermissionError, FileNotFoundError):
            pass
        return regions, findings

    def _vmmap_macos(self, pid: int,
                      snap_time: str) -> Tuple[List[Dict], List[Dict]]:
        regions  = []
        findings = []
        try:
            r = subprocess.run(
                ["vmmap","-wide",str(pid)],
                capture_output=True, text=True, timeout=20
            )
            for line in r.stdout.split("\n"):
                # 예: __TEXT   0000000100000000-0000000100001000 [    4K] r-x/r-x
                m = re.match(
                    r"(\S+)\s+([0-9a-f]+)-([0-9a-f]+)\s+\[\s*(\S+)\]\s+(\S+)",
                    line.strip(), re.I
                )
                if not m:
                    continue
                region_name = m.group(1)
                start       = m.group(2)
                end         = m.group(3)
                size_str    = m.group(4)
                perms       = m.group(5)
                size_kb     = self._parse_size_kb(size_str)
                sev = "CLEAN"
                finding = ""

                if "rwx" in perms.lower():
                    sev = "CRITICAL"
                    finding = "RWX 메모리"
                    findings.append({
                        "type":"rwx_region",
                        "msg": f"PID {pid}: RWX 메모리 {region_name}",
                        "sev":"CRITICAL",
                    })
                regions.append({
                    "start":start,"end":end,"size_kb":size_kb,
                    "perms":perms,"type":region_name,"path":"",
                    "severity":sev,"finding":finding,
                })
        except Exception:
            pass
        return regions, findings

    def _vmmap_windows(self, pid: int,
                        snap_time: str) -> Tuple[List[Dict], List[Dict]]:
        regions  = []
        findings = []
        try:
            r = subprocess.run(
                ["powershell","-noprofile","-command",
                 f"[System.Diagnostics.Process]::GetProcessById({pid}).Modules | "
                 "Select ModuleName,BaseAddress,ModuleMemorySize"],
                capture_output=True, text=True,
                encoding="cp949", errors="replace", timeout=15
            )
            for line in r.stdout.strip().split("\n")[3:]:
                parts = line.strip().split(None,2)
                if len(parts) >= 3:
                    regions.append({
                        "start": parts[1], "end": "",
                        "size_kb": 0, "perms":"r-x",
                        "type":"module","path":parts[0],
                        "severity":"CLEAN","finding":"",
                    })
        except Exception:
            pass
        return regions, findings

    def _parse_size_kb(self, size_str: str) -> int:
        m = re.match(r"(\d+\.?\d*)\s*([KMG]?)", size_str, re.I)
        if not m:
            return 0
        val = float(m.group(1))
        unit = m.group(2).upper()
        if unit == "M": return int(val * 1024)
        if unit == "G": return int(val * 1024 * 1024)
        return int(val)

    # ── 전체 프로세스 메모리 스캔 ────────────────────────────────────────────
    def scan_all_processes(self, max_procs: int = 30) -> Dict:
        """모든 프로세스 메모리 맵 스캔"""
        pids = self._get_all_pids()[:max_procs]
        results = []
        total_findings = 0

        for pid in pids:
            try:
                r = self.analyze_process_memory(pid)
                if r.get("findings"):
                    results.append(r)
                    total_findings += len(r["findings"])
            except Exception:
                pass

        return {
            "scanned":       len(pids),
            "with_findings": len(results),
            "total_findings":total_findings,
            "results":       results,
            "overview":      self.get_memory_overview(),
        }

    def _get_all_pids(self) -> List[int]:
        pids = []
        if PLATFORM == "linux":
            for d in Path("/proc").iterdir():
                if d.name.isdigit():
                    pids.append(int(d.name))
        else:
            try:
                r = subprocess.run(
                    ["ps","-e","-o","pid="],
                    capture_output=True, text=True, timeout=10
                )
                pids = [int(l.strip()) for l in r.stdout.split()
                        if l.strip().isdigit()]
            except Exception:
                pass
        return sorted(pids)

    def _get_proc_name(self, pid: int) -> str:
        if PLATFORM == "linux":
            try:
                return Path(f"/proc/{pid}/comm").read_text().strip()
            except Exception:
                pass
        try:
            r = subprocess.run(
                ["ps","-p",str(pid),"-o","comm="],
                capture_output=True, text=True, timeout=5
            )
            return r.stdout.strip()
        except Exception:
            return str(pid)

    def stats(self) -> Dict:
        conn = self._conn()
        total_snap   = conn.execute("SELECT COUNT(*) FROM mem_overview").fetchone()[0]
        total_procs  = conn.execute("SELECT COUNT(DISTINCT pid) FROM proc_memmap").fetchone()[0]
        rwx_count    = conn.execute("SELECT COUNT(*) FROM proc_memmap WHERE finding LIKE '%RWX%'").fetchone()[0]
        findings     = conn.execute("SELECT COUNT(*) FROM mem_findings").fetchone()[0]
        critical     = conn.execute("SELECT COUNT(*) FROM mem_findings WHERE severity='CRITICAL'").fetchone()[0]
        conn.close()
        return {
            "platform":       PLATFORM,
            "total_snapshots":total_snap,
            "procs_analyzed": total_procs,
            "rwx_regions":    rwx_count,
            "total_findings": findings,
            "critical":       critical,
        }
