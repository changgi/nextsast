"""
forensic/collectors/virustotal_scanner.py
NextSAST v7.1 — VirusTotal 통합 스캐너

Process Explorer와 동일한 방식으로:
  - 실행 중 프로세스 해시 → VirusTotal 자동 조회
  - 파일 해시 (MD5·SHA1·SHA256) 조회/업로드
  - URL·도메인 악성 여부 확인
  - IP 주소 평판 조회
  - 포렌식 수집 파일 자동 VT 검사
  - 브라우저 다운로드 파일 VT 검사
  - 설치된 프로그램 해시 검사
  - 증분 캐싱 (24시간, API 사용량 최소화)

API Rate Limiting:
  - Free:    4 req/min, 500 req/day
  - Premium: 무제한
"""
from __future__ import annotations

import base64
import hashlib
import io
import json
import logging
import os
import platform
import re
import sqlite3
import subprocess
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone, timedelta
from pathlib import Path
from typing import Dict, List, Optional, Tuple

logger = logging.getLogger(__name__)
PLATFORM = platform.system().lower()

VT_BASE_URL = "https://www.virustotal.com/api/v3"

# 악성 엔진 수 임계값
MALICIOUS_THRESHOLDS = {
    "CRITICAL": 10,   # 10개 이상 엔진 탐지
    "HIGH":      5,   # 5~9개 엔진 탐지
    "MEDIUM":    2,   # 2~4개 엔진 탐지
    "LOW":       1,   # 1개 엔진 탐지
    "CLEAN":     0,   # 0개 탐지
}

# 주요 AV 엔진 목록 (신뢰도 높은 엔진)
TRUSTED_ENGINES = {
    "Microsoft", "Kaspersky", "Symantec", "McAfee", "Sophos",
    "ESET-NOD32", "Bitdefender", "CrowdStrike Falcon", "SentinelOne",
    "AhnLab-V3", "ALYac",  # 한국 엔진
    "ClamAV", "Malwarebytes", "TrendMicro", "Avast", "AVG",
    "F-Secure", "DrWeb", "Fortinet", "Panda",
}


class VirusTotalScanner:
    """
    VirusTotal API v3 통합 스캐너

    Process Explorer 방식:
      - 프로세스 → 파일 경로 → SHA256 해시 → VT 조회
      - 결과: 탐지 엔진 수, 악성 여부, 주요 엔진 판정
    """

    def __init__(self, api_key: str = None,
                 db_path: str = "./forensic_data/vt_cache.db",
                 cache_hours: int = 24,
                 rate_limit: int = 4):
        """
        Args:
            api_key:     VirusTotal API 키 (환경변수 VT_API_KEY 우선)
            db_path:     결과 캐시 DB
            cache_hours: 캐시 유효 시간 (기본 24시간)
            rate_limit:  분당 요청 수 (Free: 4)
        """
        self.api_key     = api_key or os.environ.get("VT_API_KEY", "")
        self.cache_hours = cache_hours
        self.rate_limit  = rate_limit
        self._req_times: List[float] = []  # Rate limiting
        Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        self.db_path = db_path
        self._init_db()

    def _init_db(self) -> None:
        conn = sqlite3.connect(self.db_path)
        conn.executescript("""
            CREATE TABLE IF NOT EXISTS vt_file_results (
                hash_sha256     TEXT PRIMARY KEY,
                hash_md5        TEXT,
                hash_sha1       TEXT,
                file_name       TEXT,
                file_path       TEXT,
                file_size       INTEGER DEFAULT 0,
                detected_by     INTEGER DEFAULT 0,
                total_engines   INTEGER DEFAULT 0,
                severity        TEXT DEFAULT 'UNKNOWN',
                malware_names   TEXT DEFAULT '[]',
                trusted_engines TEXT DEFAULT '{}',
                vt_link         TEXT,
                scan_date       TEXT,
                cached_at       TEXT,
                source          TEXT DEFAULT 'hash_lookup'
            );
            CREATE TABLE IF NOT EXISTS vt_url_results (
                url_hash        TEXT PRIMARY KEY,
                url             TEXT,
                detected_by     INTEGER DEFAULT 0,
                total_engines   INTEGER DEFAULT 0,
                severity        TEXT DEFAULT 'UNKNOWN',
                categories      TEXT DEFAULT '{}',
                vt_link         TEXT,
                cached_at       TEXT
            );
            CREATE TABLE IF NOT EXISTS vt_ip_results (
                ip              TEXT PRIMARY KEY,
                country         TEXT,
                as_owner        TEXT,
                malicious_count INTEGER DEFAULT 0,
                suspicious_count INTEGER DEFAULT 0,
                severity        TEXT DEFAULT 'UNKNOWN',
                last_analysis   TEXT,
                vt_link         TEXT,
                cached_at       TEXT
            );
            CREATE TABLE IF NOT EXISTS vt_process_scan (
                id              INTEGER PRIMARY KEY AUTOINCREMENT,
                pid             INTEGER,
                process_name    TEXT,
                exe_path        TEXT,
                hash_sha256     TEXT,
                severity        TEXT DEFAULT 'UNKNOWN',
                detected_by     INTEGER DEFAULT 0,
                scanned_at      TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_vt_sev ON vt_file_results(severity);
            CREATE INDEX IF NOT EXISTS idx_vt_ts  ON vt_file_results(cached_at);
        """)
        conn.commit()
        conn.close()

    def _conn(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    # ── 파일 해시 조회 ────────────────────────────────────────────────────────
    def check_file_hash(self, file_path: str = None,
                        sha256: str = None) -> Optional[Dict]:
        """
        파일 SHA256 해시로 VT 조회 (Process Explorer 방식)

        Args:
            file_path: 파일 경로 (해시 자동 계산)
            sha256:    직접 SHA256 해시 제공

        Returns:
            VT 결과 dict 또는 None (API 키 없음/오류)
        """
        if not self.api_key:
            return {"error": "VT_API_KEY 미설정", "severity": "UNKNOWN"}

        # 해시 계산
        if file_path and not sha256:
            sha256 = self._calc_sha256(file_path)
            if not sha256:
                return {"error": "파일 읽기 실패", "severity": "UNKNOWN"}

        if not sha256:
            return {"error": "해시 없음", "severity": "UNKNOWN"}

        sha256 = sha256.lower()

        # 캐시 확인
        cached = self._get_cached_file(sha256)
        if cached:
            return cached

        # VT API 호출
        self._rate_limit_wait()
        try:
            result = self._api_get(f"/files/{sha256}")
            parsed = self._parse_file_result(result, sha256, file_path)
            self._cache_file_result(parsed)
            return parsed
        except urllib.error.HTTPError as e:
            if e.code == 404:
                # VT에 없는 파일 — 업로드 제안
                return {
                    "sha256": sha256,
                    "severity": "UNKNOWN",
                    "not_found": True,
                    "message": "VT DB에 없음 — 업로드 권장",
                    "upload_url": f"{VT_BASE_URL}/files",
                }
            return {"error": str(e), "severity": "UNKNOWN"}
        except Exception as e:
            return {"error": str(e)[:100], "severity": "UNKNOWN"}

    def check_file_batch(self, file_paths: List[str],
                          max_files: int = 50) -> List[Dict]:
        """
        파일 목록 일괄 VT 조회 (Rate Limit 준수)
        """
        results = []
        for fpath in file_paths[:max_files]:
            if not os.path.isfile(fpath):
                continue
            result = self.check_file_hash(file_path=fpath)
            if result:
                result["file_path"] = fpath
                results.append(result)
        return results

    def upload_file(self, file_path: str) -> Optional[Dict]:
        """
        파일을 VT에 업로드하여 분석 요청
        (VT DB에 없는 파일 또는 재분석 필요 시)
        """
        if not self.api_key:
            return {"error": "API 키 없음"}
        if not os.path.exists(file_path):
            return {"error": "파일 없음"}

        file_size = os.path.getsize(file_path)
        if file_size > 650 * 1024 * 1024:  # 650MB 제한
            return {"error": "파일 크기 초과 (650MB)"}

        self._rate_limit_wait()
        try:
            # 32MB 이하: 직접 업로드
            if file_size <= 32 * 1024 * 1024:
                url = f"{VT_BASE_URL}/files"
            else:
                # 대용량: URL 요청 후 업로드
                r = self._api_get("/files/upload_url")
                url = r.get("data","")

            with open(file_path, "rb") as f:
                file_data = f.read()

            boundary = "----VTNextSAST7"
            fname    = os.path.basename(file_path)
            body = (
                f"--{boundary}\r\n"
                f'Content-Disposition: form-data; name="file"; filename="{fname}"\r\n'
                f"Content-Type: application/octet-stream\r\n\r\n"
            ).encode() + file_data + f"\r\n--{boundary}--\r\n".encode()

            req = urllib.request.Request(
                url, data=body,
                headers={
                    "x-apikey": self.api_key,
                    "Content-Type": f"multipart/form-data; boundary={boundary}",
                    "User-Agent": "NextSAST/7.1",
                },
                method="POST"
            )
            with urllib.request.urlopen(req, timeout=60) as resp:
                data = json.loads(resp.read())
            analysis_id = data.get("data",{}).get("id","")
            return {
                "uploaded":    True,
                "analysis_id": analysis_id,
                "check_url":   f"https://www.virustotal.com/gui/file-analysis/{analysis_id}",
            }
        except Exception as e:
            return {"error": str(e)[:100]}

    # ── URL 조회 ──────────────────────────────────────────────────────────────
    def check_url(self, url: str) -> Optional[Dict]:
        """URL 악성 여부 VT 조회"""
        if not self.api_key:
            return {"error": "API 키 없음"}

        url_id = base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")
        url_hash = hashlib.md5(url.encode()).hexdigest()

        # 캐시 확인
        cached = self._get_cached_url(url_hash)
        if cached:
            return cached

        self._rate_limit_wait()
        try:
            result = self._api_get(f"/urls/{url_id}")
            parsed = self._parse_url_result(result, url, url_hash)
            self._cache_url_result(parsed)
            return parsed
        except urllib.error.HTTPError as e:
            if e.code == 404:
                # URL 스캔 요청
                return self._submit_url(url)
            return {"error": str(e)[:100]}
        except Exception as e:
            return {"error": str(e)[:100]}

    def _submit_url(self, url: str) -> Dict:
        """URL을 VT에 스캔 요청"""
        self._rate_limit_wait()
        try:
            data = f"url={urllib.parse.quote(url)}".encode()
            req = urllib.request.Request(
                f"{VT_BASE_URL}/urls", data=data,
                headers={
                    "x-apikey": self.api_key,
                    "Content-Type": "application/x-www-form-urlencoded",
                    "User-Agent": "NextSAST/7.1",
                },
                method="POST"
            )
            with urllib.request.urlopen(req, timeout=15) as resp:
                r = json.loads(resp.read())
            analysis_id = r.get("data",{}).get("id","")
            return {
                "url":         url,
                "submitted":   True,
                "analysis_id": analysis_id,
                "severity":    "UNKNOWN",
            }
        except Exception as e:
            return {"error": str(e)[:100], "severity": "UNKNOWN"}

    # ── IP 조회 ───────────────────────────────────────────────────────────────
    def check_ip(self, ip: str) -> Optional[Dict]:
        """IP 주소 평판 VT 조회"""
        # 사설 IP는 API 없이도 즉시 CLEAN 반환
        if self._is_private_ip(ip):
            return {"ip": ip, "severity": "CLEAN",
                    "message": "사설 IP — 조회 제외"}

        if not self.api_key:
            return {"error": "API 키 없음", "ip": ip}

        # 캐시 확인
        cached = self._get_cached_ip(ip)
        if cached:
            return cached

        self._rate_limit_wait()
        try:
            result = self._api_get(f"/ip_addresses/{ip}")
            parsed = self._parse_ip_result(result, ip)
            self._cache_ip_result(parsed)
            return parsed
        except Exception as e:
            return {"error": str(e)[:100], "ip": ip, "severity": "UNKNOWN"}

    def check_domain(self, domain: str) -> Optional[Dict]:
        """도메인 평판 VT 조회"""
        if not self.api_key:
            return {"error": "API 키 없음"}
        self._rate_limit_wait()
        try:
            result = self._api_get(f"/domains/{domain}")
            attrs = result.get("data",{}).get("attributes",{})
            stats = attrs.get("last_analysis_stats",{})
            malicious = stats.get("malicious",0)
            suspicious = stats.get("suspicious",0)
            severity = self._stats_to_severity(malicious)
            return {
                "domain":     domain,
                "malicious":  malicious,
                "suspicious": suspicious,
                "severity":   severity,
                "categories": attrs.get("categories",{}),
                "vt_link":    f"https://www.virustotal.com/gui/domain/{domain}",
            }
        except Exception as e:
            return {"error": str(e)[:100], "domain": domain}

    # ── 프로세스 스캐너 (Process Explorer 방식) ───────────────────────────────
    def scan_running_processes(self,
                                max_procs: int = 100) -> List[Dict]:
        """
        실행 중인 모든 프로세스의 실행 파일을 VT로 검사
        Process Explorer와 동일한 방식

        Returns:
            프로세스별 VT 결과 목록
        """
        processes = self._get_running_processes()
        results   = []
        checked   = set()

        print(f"  [VT] 프로세스 {len(processes)}개 스캔 중...")
        for proc in processes[:max_procs]:
            exe = proc.get("exe","")
            if not exe or exe in checked:
                continue
            if not os.path.exists(exe):
                continue
            checked.add(exe)

            vt_result = self.check_file_hash(file_path=exe)
            if vt_result:
                merged = {**proc, **vt_result,
                          "exe_path": exe,
                          "scanned_at": datetime.now(timezone.utc).isoformat()}
                results.append(merged)

                # DB 저장
                conn = self._conn()
                conn.execute("""
                    INSERT OR IGNORE INTO vt_process_scan
                    (pid, process_name, exe_path, hash_sha256,
                     severity, detected_by, scanned_at)
                    VALUES (?,?,?,?,?,?,?)
                """, (
                    proc.get("pid",0), proc.get("name",""),
                    exe, vt_result.get("sha256",""),
                    vt_result.get("severity","UNKNOWN"),
                    vt_result.get("detected_by",0),
                    datetime.now(timezone.utc).isoformat(),
                ))
                conn.commit()
                conn.close()

            time.sleep(0.1)  # Rate limiting

        return results

    def _get_running_processes(self) -> List[Dict]:
        """실행 중인 프로세스 목록 (OS별)"""
        processes = []
        if PLATFORM == "windows":
            try:
                output = subprocess.run(
                    ["tasklist", "/FO", "CSV", "/NH"],
                    capture_output=True, text=True,
                    encoding="cp949", errors="replace", timeout=15
                ).stdout
                for line in output.strip().split("\n"):
                    parts = re.findall(r'"([^"]*)"', line)
                    if len(parts) >= 2:
                        processes.append({
                            "name": parts[0], "pid": int(parts[1]) if parts[1].isdigit() else 0
                        })
                # 실행 파일 경로 가져오기
                wmic = subprocess.run(
                    ["wmic", "process", "get", "ProcessId,ExecutablePath"],
                    capture_output=True, text=True,
                    encoding="cp949", errors="replace", timeout=15
                ).stdout
                exe_map = {}
                for line in wmic.strip().split("\n")[1:]:
                    parts = line.strip().rsplit(None, 1)
                    if len(parts) == 2 and parts[1].isdigit():
                        exe_map[int(parts[1])] = parts[0]
                for p in processes:
                    p["exe"] = exe_map.get(p.get("pid",0),"")
            except Exception:
                pass

        elif PLATFORM in ("linux", "darwin"):
            try:
                output = subprocess.run(
                    ["ps", "aux", "--no-headers"] if PLATFORM == "linux"
                    else ["ps", "aux"],
                    capture_output=True, text=True, timeout=15
                ).stdout
                for line in output.strip().split("\n")[1:]:
                    parts = line.split(None, 10)
                    if len(parts) >= 11:
                        pid  = int(parts[1]) if parts[1].isdigit() else 0
                        cmd  = parts[10].split()[0] if parts[10].strip() else ""
                        name = os.path.basename(cmd)
                        # /proc/PID/exe (Linux)
                        exe = ""
                        if PLATFORM == "linux":
                            try:
                                exe = os.readlink(f"/proc/{pid}/exe")
                            except (OSError, PermissionError):
                                exe = cmd if os.path.isabs(cmd) else ""
                        else:
                            exe = cmd if os.path.isabs(cmd) else ""
                        if exe:
                            processes.append({"pid":pid,"name":name,"exe":exe})
            except Exception:
                pass

        return processes[:200]

    # ── 포렌식 파일 자동 검사 ─────────────────────────────────────────────────
    def scan_forensic_files(self, forensic_dir: str = "./forensic_data",
                             max_files: int = 50) -> List[Dict]:
        """
        포렌식 수집에서 발견된 실행 파일 및 의심 파일 VT 검사
        """
        suspicious_files = []

        # 임시 디렉토리 실행 파일
        temp_dirs = []
        if PLATFORM == "windows":
            temp_dirs = [os.environ.get("TEMP",""), os.environ.get("TMP","")]
        else:
            temp_dirs = ["/tmp", "/var/tmp"]

        exe_exts = {".exe",".dll",".bat",".cmd",".vbs",".ps1",
                    ".sh",".elf",".so",".dylib",".jar",".py"}

        for temp_dir in temp_dirs:
            if not temp_dir or not os.path.isdir(temp_dir):
                continue
            try:
                for fname in os.listdir(temp_dir)[:200]:
                    fpath = os.path.join(temp_dir, fname)
                    ext   = os.path.splitext(fname)[1].lower()
                    if ext in exe_exts and os.path.isfile(fpath):
                        suspicious_files.append(fpath)
            except (PermissionError, OSError):
                pass

        # userdata DB에서 민감 파일 경로 수집
        ud_db = os.path.join(forensic_dir, "forensic_userdata.db")
        if os.path.exists(ud_db):
            try:
                conn = sqlite3.connect(ud_db)
                rows = conn.execute("""
                    SELECT DISTINCT file_path FROM userdata_items
                    WHERE severity IN ('CRITICAL','HIGH')
                    AND file_path LIKE '%.exe' OR file_path LIKE '%.dll'
                    LIMIT 50
                """).fetchall()
                conn.close()
                for (fpath,) in rows:
                    if os.path.exists(fpath):
                        suspicious_files.append(fpath)
            except Exception:
                pass

        if not suspicious_files:
            return []

        print(f"  [VT] 포렌식 의심 파일 {len(suspicious_files)}개 검사...")
        return self.check_file_batch(suspicious_files[:max_files])

    # ── 브라우저 다운로드 검사 ────────────────────────────────────────────────
    def scan_browser_downloads(self, forensic_dir: str = "./forensic_data",
                                max_files: int = 30) -> List[Dict]:
        """브라우저 다운로드 파일 VT 검사"""
        br_db = os.path.join(forensic_dir, "forensic_browser.db")
        if not os.path.exists(br_db):
            return []

        results = []
        try:
            conn = sqlite3.connect(br_db)
            conn.row_factory = sqlite3.Row
            rows = conn.execute("""
                SELECT local_path, file_name, url, severity
                FROM browser_downloads
                WHERE severity != 'INFO'
                ORDER BY downloaded_at DESC LIMIT ?
            """, (max_files,)).fetchall()
            conn.close()

            for row in rows:
                fpath = row["local_path"] or ""
                if not fpath or not os.path.exists(fpath):
                    continue
                vt_result = self.check_file_hash(file_path=fpath)
                if vt_result:
                    results.append({
                        **vt_result,
                        "file_name": row["file_name"],
                        "download_url": row["url"],
                        "browser_severity": row["severity"],
                    })
        except Exception:
            pass
        return results

    # ── 전체 분석 실행 ────────────────────────────────────────────────────────
    def run_full_scan(self, scan_processes: bool = True,
                      scan_forensic: bool = True,
                      scan_downloads: bool = True,
                      forensic_dir: str = "./forensic_data") -> Dict:
        """
        전체 VT 통합 스캔 실행

        Returns:
            {
              "processes": [...],
              "forensic_files": [...],
              "browser_downloads": [...],
              "summary": {...}
            }
        """
        results = {
            "processes":          [],
            "forensic_files":     [],
            "browser_downloads":  [],
            "summary": {
                "total_scanned": 0,
                "malicious":     0,
                "suspicious":    0,
                "clean":         0,
            },
            "scanned_at": datetime.now(timezone.utc).isoformat(),
        }

        if not self.api_key:
            results["error"] = "VT_API_KEY 미설정 — 환경변수 또는 config에 설정 필요"
            return results

        if scan_processes:
            print("[VT] 프로세스 스캔...")
            results["processes"] = self.scan_running_processes(max_procs=50)

        if scan_forensic:
            print("[VT] 포렌식 파일 스캔...")
            results["forensic_files"] = self.scan_forensic_files(
                forensic_dir=forensic_dir, max_files=30)

        if scan_downloads:
            print("[VT] 브라우저 다운로드 스캔...")
            results["browser_downloads"] = self.scan_browser_downloads(
                forensic_dir=forensic_dir, max_files=20)

        # 통계
        all_results = (results["processes"] +
                       results["forensic_files"] +
                       results["browser_downloads"])
        for r in all_results:
            sev = r.get("severity","UNKNOWN")
            results["summary"]["total_scanned"] += 1
            if sev in ("CRITICAL","HIGH"):
                results["summary"]["malicious"] += 1
            elif sev == "MEDIUM":
                results["summary"]["suspicious"] += 1
            elif sev == "CLEAN":
                results["summary"]["clean"] += 1

        return results

    # ── 결과 조회 ─────────────────────────────────────────────────────────────
    def get_malicious_files(self, min_detected: int = 1) -> List[Dict]:
        """악성으로 탐지된 파일 목록"""
        conn = self._conn()
        rows = conn.execute("""
            SELECT * FROM vt_file_results
            WHERE detected_by >= ?
            ORDER BY detected_by DESC
        """, (min_detected,)).fetchall()
        conn.close()
        return [dict(r) for r in rows]

    def get_process_scan_results(self) -> List[Dict]:
        """프로세스 스캔 결과"""
        conn = self._conn()
        rows = conn.execute("""
            SELECT * FROM vt_process_scan
            WHERE severity NOT IN ('CLEAN','UNKNOWN')
            ORDER BY detected_by DESC, scanned_at DESC
        """).fetchall()
        conn.close()
        return [dict(r) for r in rows]

    def stats(self) -> Dict:
        conn = self._conn()
        total_files = conn.execute(
            "SELECT COUNT(*) FROM vt_file_results"
        ).fetchone()[0]
        malicious = conn.execute(
            "SELECT COUNT(*) FROM vt_file_results WHERE detected_by > 0"
        ).fetchone()[0]
        by_sev = {r[0]:r[1] for r in conn.execute(
            "SELECT severity, COUNT(*) FROM vt_file_results GROUP BY severity"
        ).fetchall()}
        total_urls = conn.execute(
            "SELECT COUNT(*) FROM vt_url_results"
        ).fetchone()[0]
        total_ips = conn.execute(
            "SELECT COUNT(*) FROM vt_ip_results"
        ).fetchone()[0]
        proc_scanned = conn.execute(
            "SELECT COUNT(*) FROM vt_process_scan"
        ).fetchone()[0]
        conn.close()
        return {
            "api_configured": bool(self.api_key),
            "total_files_checked": total_files,
            "malicious_files":     malicious,
            "by_severity":         by_sev,
            "urls_checked":        total_urls,
            "ips_checked":         total_ips,
            "processes_scanned":   proc_scanned,
            "cache_hours":         self.cache_hours,
            "rate_limit":          f"{self.rate_limit} req/min",
        }

    # ── VT 결과 파서 ──────────────────────────────────────────────────────────
    def _parse_file_result(self, data: Dict, sha256: str,
                            file_path: str = None) -> Dict:
        attrs = data.get("data", {}).get("attributes", {})
        stats = attrs.get("last_analysis_stats", {})
        malicious  = stats.get("malicious", 0)
        suspicious = stats.get("suspicious", 0)
        total      = sum(stats.values())
        detected   = malicious + suspicious

        # 주요 엔진 판정 수집
        analysis_results = attrs.get("last_analysis_results", {})
        malware_names = []
        trusted_detections = {}
        for engine, res in analysis_results.items():
            if res.get("category") in ("malicious", "suspicious"):
                name = res.get("result","") or ""
                if name:
                    malware_names.append(name)
                if engine in TRUSTED_ENGINES:
                    trusted_detections[engine] = name

        severity = self._stats_to_severity(detected)
        sha256_lower = sha256.lower()

        return {
            "sha256":           sha256_lower,
            "md5":              attrs.get("md5",""),
            "sha1":             attrs.get("sha1",""),
            "file_name":        attrs.get("meaningful_name") or
                                (os.path.basename(file_path) if file_path else ""),
            "file_path":        file_path or "",
            "file_size":        attrs.get("size", 0),
            "detected_by":      detected,
            "malicious":        malicious,
            "suspicious":       suspicious,
            "total_engines":    total,
            "severity":         severity,
            "malware_names":    list(set(malware_names))[:10],
            "trusted_engines":  trusted_detections,
            "scan_date":        attrs.get("last_analysis_date",""),
            "vt_link":          f"https://www.virustotal.com/gui/file/{sha256_lower}",
            "type_description": attrs.get("type_description",""),
        }

    def _parse_url_result(self, data: Dict, url: str,
                           url_hash: str) -> Dict:
        attrs = data.get("data", {}).get("attributes", {})
        stats = attrs.get("last_analysis_stats", {})
        malicious  = stats.get("malicious", 0)
        suspicious = stats.get("suspicious", 0)
        detected   = malicious + suspicious
        url_id     = base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")
        return {
            "url_hash":     url_hash,
            "url":          url,
            "detected_by":  detected,
            "total_engines": sum(stats.values()),
            "severity":     self._stats_to_severity(detected),
            "categories":   attrs.get("categories", {}),
            "vt_link":      f"https://www.virustotal.com/gui/url/{url_id}",
            "cached_at":    datetime.now(timezone.utc).isoformat(),
        }

    def _parse_ip_result(self, data: Dict, ip: str) -> Dict:
        attrs = data.get("data", {}).get("attributes", {})
        stats = attrs.get("last_analysis_stats", {})
        mal   = stats.get("malicious", 0)
        sus   = stats.get("suspicious", 0)
        return {
            "ip":               ip,
            "country":          attrs.get("country",""),
            "as_owner":         attrs.get("as_owner",""),
            "malicious_count":  mal,
            "suspicious_count": sus,
            "severity":         self._stats_to_severity(mal + sus),
            "last_analysis":    attrs.get("last_analysis_date",""),
            "vt_link":          f"https://www.virustotal.com/gui/ip-address/{ip}",
            "cached_at":        datetime.now(timezone.utc).isoformat(),
        }

    # ── 캐시 ──────────────────────────────────────────────────────────────────
    def _get_cached_file(self, sha256: str) -> Optional[Dict]:
        conn = self._conn()
        row  = conn.execute(
            "SELECT * FROM vt_file_results WHERE hash_sha256=?",
            (sha256.lower(),)
        ).fetchone()
        conn.close()
        if not row:
            return None
        cached_at = row["cached_at"] or ""
        try:
            age = (datetime.now(timezone.utc) -
                   datetime.fromisoformat(cached_at)).total_seconds() / 3600
            if age < self.cache_hours:
                r = dict(row)
                r["from_cache"] = True
                r["malware_names"] = json.loads(r.get("malware_names","[]") or "[]")
                r["trusted_engines"] = json.loads(r.get("trusted_engines","{}") or "{}")
                return r
        except Exception:
            pass
        return None

    def _get_cached_url(self, url_hash: str) -> Optional[Dict]:
        conn = self._conn()
        row  = conn.execute(
            "SELECT * FROM vt_url_results WHERE url_hash=?",
            (url_hash,)
        ).fetchone()
        conn.close()
        if row:
            r = dict(row)
            r["from_cache"] = True
            r["categories"] = json.loads(r.get("categories","{}") or "{}")
            return r
        return None

    def _get_cached_ip(self, ip: str) -> Optional[Dict]:
        conn = self._conn()
        row  = conn.execute(
            "SELECT * FROM vt_ip_results WHERE ip=?", (ip,)
        ).fetchone()
        conn.close()
        if row:
            r = dict(row)
            r["from_cache"] = True
            return r
        return None

    def _cache_file_result(self, r: Dict) -> None:
        now  = datetime.now(timezone.utc).isoformat()
        conn = self._conn()
        try:
            conn.execute("""
                INSERT OR REPLACE INTO vt_file_results
                (hash_sha256, hash_md5, hash_sha1, file_name, file_path,
                 file_size, detected_by, total_engines, severity,
                 malware_names, trusted_engines, vt_link,
                 scan_date, cached_at)
                VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)
            """, (
                r.get("sha256",""), r.get("md5",""), r.get("sha1",""),
                r.get("file_name","")[:200], r.get("file_path","")[:500],
                r.get("file_size",0),
                r.get("detected_by",0), r.get("total_engines",0),
                r.get("severity","UNKNOWN"),
                json.dumps(r.get("malware_names",[])),
                json.dumps(r.get("trusted_engines",{})),
                r.get("vt_link",""),
                str(r.get("scan_date","")), now,
            ))
            conn.commit()
        except sqlite3.Error:
            pass
        conn.close()

    def _cache_url_result(self, r: Dict) -> None:
        conn = self._conn()
        try:
            conn.execute("""
                INSERT OR REPLACE INTO vt_url_results
                (url_hash, url, detected_by, total_engines, severity,
                 categories, vt_link, cached_at)
                VALUES (?,?,?,?,?,?,?,?)
            """, (
                r.get("url_hash",""), r.get("url","")[:1000],
                r.get("detected_by",0), r.get("total_engines",0),
                r.get("severity","UNKNOWN"),
                json.dumps(r.get("categories",{})),
                r.get("vt_link",""),
                datetime.now(timezone.utc).isoformat(),
            ))
            conn.commit()
        except sqlite3.Error:
            pass
        conn.close()

    def _cache_ip_result(self, r: Dict) -> None:
        conn = self._conn()
        try:
            conn.execute("""
                INSERT OR REPLACE INTO vt_ip_results
                (ip, country, as_owner, malicious_count, suspicious_count,
                 severity, last_analysis, vt_link, cached_at)
                VALUES (?,?,?,?,?,?,?,?,?)
            """, (
                r.get("ip",""), r.get("country",""), r.get("as_owner",""),
                r.get("malicious_count",0), r.get("suspicious_count",0),
                r.get("severity","UNKNOWN"),
                str(r.get("last_analysis","")),
                r.get("vt_link",""),
                datetime.now(timezone.utc).isoformat(),
            ))
            conn.commit()
        except sqlite3.Error:
            pass
        conn.close()

    # ── 유틸 ──────────────────────────────────────────────────────────────────
    def _api_get(self, endpoint: str) -> Dict:
        url = VT_BASE_URL + endpoint
        req = urllib.request.Request(
            url,
            headers={
                "x-apikey":   self.api_key,
                "User-Agent": "NextSAST/7.1",
                "Accept":     "application/json",
            }
        )
        with urllib.request.urlopen(req, timeout=15) as resp:
            return json.loads(resp.read().decode())

    def _rate_limit_wait(self) -> None:
        """Rate limit 준수 (분당 요청 수 제한)"""
        now    = time.time()
        window = 60.0 / self.rate_limit
        self._req_times = [t for t in self._req_times if now - t < 60]
        if len(self._req_times) >= self.rate_limit:
            sleep_secs = max(0, window - (now - self._req_times[0]))
            if sleep_secs > 0:
                time.sleep(sleep_secs)
        self._req_times.append(time.time())

    def _calc_sha256(self, file_path: str) -> Optional[str]:
        try:
            h = hashlib.sha256()
            with open(file_path, "rb") as f:
                for chunk in iter(lambda: f.read(65536), b""):
                    h.update(chunk)
            return h.hexdigest()
        except (OSError, PermissionError):
            return None

    def _calc_md5(self, file_path: str) -> Optional[str]:
        try:
            h = hashlib.md5()
            with open(file_path, "rb") as f:
                for chunk in iter(lambda: f.read(65536), b""):
                    h.update(chunk)
            return h.hexdigest()
        except (OSError, PermissionError):
            return None

    def _stats_to_severity(self, detected: int) -> str:
        if detected >= MALICIOUS_THRESHOLDS["CRITICAL"]: return "CRITICAL"
        if detected >= MALICIOUS_THRESHOLDS["HIGH"]:     return "HIGH"
        if detected >= MALICIOUS_THRESHOLDS["MEDIUM"]:   return "MEDIUM"
        if detected >= MALICIOUS_THRESHOLDS["LOW"]:      return "LOW"
        return "CLEAN"

    def _is_private_ip(self, ip: str) -> bool:
        parts = ip.split(".")
        if len(parts) != 4:
            return False
        try:
            p = [int(x) for x in parts]
            return (p[0] == 10 or p[0] == 127 or
                    (p[0]==172 and 16<=p[1]<=31) or
                    (p[0]==192 and p[1]==168))
        except ValueError:
            return False


# ── HTML 리포트 생성 ──────────────────────────────────────────────────────────
def generate_vt_html_report(scanner: VirusTotalScanner,
                             scan_result: Dict,
                             output_path: str) -> str:
    """VirusTotal 스캔 결과 HTML 보고서"""
    now = datetime.now().strftime("%Y-%m-%d %H:%M")
    s   = scan_result.get("summary", {})

    sev_color = {"CRITICAL":"#ff3b5c","HIGH":"#ff6b35",
                 "MEDIUM":"#ffd700","LOW":"#00d4ff","CLEAN":"#00ff88"}

    def rows_html(items: List[Dict], cols: List[Tuple]) -> str:
        html = ""
        for item in items[:20]:
            sev = item.get("severity","UNKNOWN")
            c   = sev_color.get(sev,"#94a3b8")
            html += "<tr>"
            for key, fmt in cols:
                val = str(item.get(key,""))
                if key == "severity":
                    html += f'<td><span style="background:{c}18;color:{c};border:1px solid {c}33;padding:2px 7px;border-radius:3px;font-size:10px;font-family:monospace;font-weight:700">{sev}</span></td>'
                elif key == "vt_link":
                    html += f'<td><a href="{val}" target="_blank" style="color:#00d4ff;font-size:11px">🔗 VT</a></td>'
                elif key == "detected_by":
                    total = item.get("total_engines",0)
                    html += f'<td style="color:{c};font-family:monospace">{val}/{total}</td>'
                else:
                    html += f'<td style="font-size:11.5px">{val[:80]}</td>'
            html += "</tr>"
        return html or '<tr><td colspan="10" style="color:#64748b">탐지 없음</td></tr>'

    proc_rows = rows_html(
        [p for p in scan_result.get("processes",[]) if p.get("severity","CLEAN") != "CLEAN"],
        [("severity",""),("name",""),("pid",""),("detected_by",""),("malware_names",""),("vt_link","")]
    )
    file_rows = rows_html(
        [f for f in scan_result.get("forensic_files",[]) if f.get("severity","CLEAN") != "CLEAN"],
        [("severity",""),("file_name",""),("detected_by",""),("type_description",""),("vt_link","")]
    )
    dl_rows = rows_html(
        [d for d in scan_result.get("browser_downloads",[]) if d.get("severity","CLEAN") != "CLEAN"],
        [("severity",""),("file_name",""),("detected_by",""),("download_url",""),("vt_link","")]
    )

    html = f"""<!DOCTYPE html>
<html lang="ko"><head><meta charset="UTF-8">
<title>NextSAST v7.1 VirusTotal 스캔 보고서</title>
<link href="https://fonts.googleapis.com/css2?family=Noto+Sans+KR:wght@400;700&display=swap" rel="stylesheet">
<style>
*{{box-sizing:border-box;margin:0;padding:0}}
body{{background:#05080f;color:#e2e8f0;font-family:'Noto Sans KR',sans-serif;padding:36px 48px;font-size:13px;line-height:1.7}}
h1{{font-size:1.6rem;color:#00d4ff;padding-bottom:10px;border-bottom:2px solid #00d4ff;margin-bottom:18px}}
h2{{font-size:1.1rem;color:#e2e8f0;margin:32px 0 12px;padding-bottom:8px;border-bottom:1px solid #1e2d45}}
.grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:12px;margin:14px 0}}
.card{{background:#111827;border:1px solid #1e2d45;border-radius:10px;padding:14px;text-align:center}}
.num{{font-size:1.9rem;font-weight:700;font-family:monospace}}
.lbl{{font-size:11px;color:#94a3b8;margin-top:3px}}
table{{width:100%;border-collapse:collapse;background:#111827;border-radius:8px;overflow:hidden;margin:10px 0}}
th{{background:#0d1220;padding:8px 12px;text-align:left;font-size:11px;color:#00d4ff;font-weight:700;text-transform:uppercase}}
td{{padding:7px 12px;border-bottom:1px solid rgba(30,45,69,.4);font-size:12px;color:#94a3b8}}
tr:last-child td{{border-bottom:none}}
.alert{{padding:12px 16px;border-radius:8px;margin:10px 0;border-left:4px solid;font-size:12.5px}}
.ad{{background:rgba(255,59,92,.07);border-color:#ff3b5c;color:#e2e8f0}}
.as{{background:rgba(0,255,136,.07);border-color:#00ff88;color:#e2e8f0}}
.ai{{background:rgba(0,212,255,.07);border-color:#00d4ff;color:#e2e8f0}}
footer{{margin-top:40px;padding-top:12px;border-top:1px solid #1e2d45;font-size:11px;color:#64748b;text-align:center}}
</style></head>
<body>
<div style="margin-bottom:12px">
  <span style="background:rgba(255,107,53,.1);color:#ff6b35;border:1px solid rgba(255,107,53,.3);padding:2px 8px;border-radius:4px;font-size:11px;font-weight:700">🔬 NextSAST v7.1</span>
  <span style="background:rgba(255,59,92,.1);color:#ff3b5c;border:1px solid rgba(255,59,92,.3);padding:2px 8px;border-radius:4px;font-size:11px;margin-left:6px">VirusTotal 스캔 보고서</span>
  <span style="font-size:11px;color:#64748b;margin-left:8px">{now}</span>
</div>
<h1>🦠 VirusTotal 통합 스캔 보고서</h1>

{'<div class="alert ad">⚠️ VT_API_KEY 미설정 — 환경변수 설정 후 재실행: export VT_API_KEY="your_key_here"</div>' if not scanner.api_key else ''}

<div class="grid">
  <div class="card" style="border-color:#ff3b5c">
    <div class="num" style="color:#ff3b5c">{s.get('malicious',0)}</div>
    <div class="lbl">악성 탐지</div>
  </div>
  <div class="card" style="border-color:#ffd700">
    <div class="num" style="color:#ffd700">{s.get('suspicious',0)}</div>
    <div class="lbl">의심 파일</div>
  </div>
  <div class="card" style="border-color:#00ff88">
    <div class="num" style="color:#00ff88">{s.get('clean',0)}</div>
    <div class="lbl">정상 확인</div>
  </div>
  <div class="card" style="border-color:#00d4ff">
    <div class="num" style="color:#00d4ff">{s.get('total_scanned',0)}</div>
    <div class="lbl">총 검사 항목</div>
  </div>
  <div class="card">
    <div class="num" style="color:#a855f7">{len(TRUSTED_ENGINES)}</div>
    <div class="lbl">신뢰 엔진 (AhnLab·Kaspersky 등)</div>
  </div>
</div>

<div class="alert ai">
  <strong>VirusTotal API v3 사용</strong> — 
  {len(scan_result.get('processes',[]))}개 프로세스 /
  {len(scan_result.get('forensic_files',[]))}개 포렌식 파일 /
  {len(scan_result.get('browser_downloads',[]))}개 다운로드 파일 검사<br>
  캐시: {scanner.cache_hours}시간 / Rate Limit: {scanner.rate_limit} req/min (Free 기준)
</div>

<h2>🔄 실행 중 프로세스 (악성 탐지)</h2>
<table>
  <tr><th>심각도</th><th>프로세스명</th><th>PID</th><th>탐지 엔진</th><th>악성코드명</th><th>VT</th></tr>
  {proc_rows}
</table>

<h2>📁 포렌식 의심 파일</h2>
<table>
  <tr><th>심각도</th><th>파일명</th><th>탐지 엔진</th><th>파일 유형</th><th>VT</th></tr>
  {file_rows}
</table>

<h2>⬇️ 브라우저 다운로드 파일</h2>
<table>
  <tr><th>심각도</th><th>파일명</th><th>탐지 엔진</th><th>다운로드 URL</th><th>VT</th></tr>
  {dl_rows}
</table>

<h2>⚙️ 설정 방법</h2>
<div style="background:#090d18;border:1px solid #1e2d45;border-radius:8px;padding:14px;font-family:monospace;font-size:12px">
  <div style="color:#64748b"># VirusTotal API 키 설정</div>
  <div style="color:#00ff88">export VT_API_KEY="your_virustotal_api_key"</div>
  <div style="margin-top:8px;color:#64748b"># 또는 Python에서</div>
  <div style="color:#00d4ff">from forensic.collectors.virustotal_scanner import VirusTotalScanner</div>
  <div style="color:#e2e8f0">scanner = VirusTotalScanner(api_key="YOUR_KEY")</div>
  <div style="color:#e2e8f0">result  = scanner.run_full_scan()</div>
  <div style="margin-top:8px;color:#64748b"># Process Explorer 방식 — 프로세스 해시 검사</div>
  <div style="color:#e2e8f0">procs = scanner.scan_running_processes()</div>
  <div style="margin-top:8px;color:#64748b"># 단일 파일 검사</div>
  <div style="color:#e2e8f0">r = scanner.check_file_hash(file_path="/path/to/file.exe")</div>
  <div style="margin-top:8px;color:#64748b"># URL 검사</div>
  <div style="color:#e2e8f0">r = scanner.check_url("https://suspicious.example.com")</div>
  <div style="margin-top:8px;color:#64748b"># IP 검사</div>
  <div style="color:#e2e8f0">r = scanner.check_ip("185.220.101.1")</div>
  <div style="margin-top:8px;color:#64748b"># Makefile</div>
  <div style="color:#ffd700">make vt-scan          # 전체 스캔</div>
  <div style="color:#ffd700">make vt-processes     # 프로세스만</div>
  <div style="color:#ffd700">make vt-stats         # 통계</div>
</div>

<footer>NextSAST v7.1 VirusTotal 보고서 | 국가기록원 기록관리교육센터 | {now}</footer>
</body></html>"""

    os.makedirs(os.path.dirname(os.path.abspath(output_path)), exist_ok=True)
    with open(output_path, "w", encoding="utf-8") as f:
        f.write(html)
    return output_path


# urllib.parse import
import urllib.parse
