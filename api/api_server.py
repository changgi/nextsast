"""
api/api_server.py — NextSAST v7.1 REST API 서버
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
FastAPI 기반 비동기 REST API

엔드포인트:
  POST /api/v1/scan/sast          — SAST 스캔 요청 (비동기)
  POST /api/v1/scan/sca           — SCA 스캔 요청
  GET  /api/v1/scan/{job_id}      — 스캔 결과 조회
  GET  /api/v1/scan/{job_id}/report — HTML 리포트
  GET  /api/v1/cve/{cve_id}       — CVE 상세 조회
  GET  /api/v1/cve/search         — CVE 검색
  GET  /api/v1/kisa/alerts        — KISA 경보단계 현황
  GET  /api/v1/compliance/isms    — ISMS-P 준수율 조회
  POST /api/v1/ci/generate        — CI/CD YAML 생성
  GET  /api/v1/health             — 헬스체크
  GET  /api/v1/stats              — 서버 통계

인증: API 키 헤더 (X-API-Key)
기획서 섹션 2 "REST API" 구현
"""
from __future__ import annotations

import hashlib
import logging
import os
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

logger = logging.getLogger("nextsast.api")


def _error_detail(exc: BaseException) -> str:
    """HTTPException 의 `detail` — 참조 ID 만 남긴다(원인은 서버 로그 `ref=`)."""
    return _api_error(exc)["error_ref"]


def _cors_origins() -> List[str]:
    """CORS 허용 출처 — 환경변수로만 연다(기본은 교차 출처 없음)."""
    raw = os.getenv("NEXTSAST_ALLOWED_ORIGINS", "")
    return [o.strip() for o in raw.split(",") if o.strip()]


def _ws_origin_ok(websocket: Any) -> bool:
    """WebSocket 핸드셰이크의 Origin 을 검사한다(교차 사이트 WebSocket 하이재킹 방지).

    Origin 이 없는 호출(같은 출처 페이지·CLI 클라이언트)은 막지 않는다. Origin 이 있는데
    허용 목록에 없으면 1008(정책 위반)으로 끊는다 — CWE-1385.
    """
    try:
        origin = (websocket.headers.get("origin") or "").strip()
    except Exception:
        return True
    if not origin:
        return True
    allowed = _cors_origins()
    if not allowed:
        # 허용 목록이 비어 있으면 같은 출처만: Host 와 Origin 의 호스트를 비교한다.
        host = (getattr(websocket.headers, "get", lambda *_: "")("host") or "").strip()
        return bool(host) and origin.split("//")[-1].split("/")[0] == host
    return origin in allowed


def _api_error(exc: BaseException, **extra: Any) -> Dict[str, Any]:
    """예외 상세는 서버 로그에만 남기고, 응답에는 참조 ID 만 돌려준다.

    `return _api_error(e)` 는 파일 경로·SQL·내부 호스트명을 그대로 클라이언트로 보낸다
    (KISA-4-01 · CWE-209). 2026-12-17 5차 자기탐지에서 이 파일 하나가 186건이었고,
    6차(4차 정리)에서 응답을 참조 ID 로 바꿀 때 원인 추적은 서버 로그(`ref=`)가 맡는다.
    """
    ref = uuid.uuid4().hex[:12]
    logger.warning("api error ref=%s: %s", ref, exc, exc_info=True)
    payload: Dict[str, Any] = {"error": "내부 처리 중 오류가 발생했습니다", "error_ref": ref}
    payload.update(extra)
    return payload

# ── FastAPI 선택적 임포트 ────────────────────────────────────────────────────

try:
    from fastapi import FastAPI, HTTPException, Header, BackgroundTasks
    from fastapi.responses import HTMLResponse
    from fastapi.middleware.cors import CORSMiddleware
    from pydantic import BaseModel, Field
    FASTAPI_AVAILABLE = True
except ImportError:
    FASTAPI_AVAILABLE = False
    # Stub 클래스 (FastAPI 미설치 시 임포트 오류 방지)
    class BaseModel:           # type: ignore[no-redef]
        pass
    def Field(*a, **kw):       # type: ignore[no-redef]
        return None


# ── 요청/응답 스키마 ─────────────────────────────────────────────────────────

class SastScanRequest(BaseModel):
    path:            str           = Field(...,  description="스캔 대상 경로")
    severity:        str           = Field("HIGH", description="최소 심각도 필터")
    enable_agents:   bool          = Field(True,  description="AI 에이전트 활성화")
    enable_l2:       bool          = Field(False, description="L2 엔진 활성화")
    standards:       List[str]     = Field(
        default_factory=lambda: ["KISA-47", "OWASP-2025"],
        description="컴플라이언스 기준"
    )
    project:         str           = Field("API Scan", description="프로젝트명")
    max_findings:    int           = Field(1000,  description="최대 결과 수")


class ScaScanRequest(BaseModel):
    path:        str            = Field(...,   description="스캔 대상 경로")
    image:       Optional[str]  = Field(None,  description="컨테이너 이미지 (선택)")
    tool:        str            = Field("auto",description="SCA 툴 선택")


class CIGenerateRequest(BaseModel):
    platform:        str        = Field("all",   description="CI 플랫폼")
    project_name:    str        = Field("my-project")
    scan_path:       str        = Field(".")
    severity_gate:   str        = Field("HIGH")
    enable_sca:      bool       = Field(True)
    enable_kisa_sync:bool       = Field(False)
    notify_slack:    bool       = Field(False)
    docker_image:    str        = Field("")


class ScanJobStatus(BaseModel):
    job_id:      str
    status:      str            # PENDING / RUNNING / DONE / ERROR
    created_at:  str
    finished_at: Optional[str]  = None
    exit_code:   Optional[int]  = None
    path:        str
    findings:    int            = 0
    critical:    int            = 0
    high:        int            = 0
    error:       Optional[str]  = None


# ── 잡 레지스트리 (인메모리) ─────────────────────────────────────────────────

@dataclass
class ScanJob:
    job_id:      str
    job_type:    str            # sast / sca
    path:        str
    status:      str = "PENDING"
    created_at:  str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    finished_at: Optional[str] = None
    exit_code:   Optional[int] = None
    findings:    List[Dict]    = field(default_factory=list)
    stats:       Dict          = field(default_factory=dict)
    meta:        Dict          = field(default_factory=dict)
    error:       Optional[str] = None
    report_html: str           = ""


class JobRegistry:
    """스캔 잡 관리 (최대 500개 유지)"""

    MAX_JOBS = 500

    def __init__(self):
        self._jobs: Dict[str, ScanJob] = {}

    def create(self, job_type: str, path: str) -> ScanJob:
        job_id = str(uuid.uuid4())[:8].upper()
        job    = ScanJob(job_id=job_id, job_type=job_type, path=path)
        self._jobs[job_id] = job
        # 오래된 잡 정리
        if len(self._jobs) > self.MAX_JOBS:
            oldest = sorted(self._jobs.keys(), key=lambda k: self._jobs[k].created_at)
            for k in oldest[:50]:
                del self._jobs[k]
        return job

    def get(self, job_id: str) -> Optional[ScanJob]:
        return self._jobs.get(job_id.upper())

    def list_recent(self, n: int = 20) -> List[ScanJob]:
        return sorted(
            self._jobs.values(),
            key=lambda j: j.created_at,
            reverse=True,
        )[:n]


# ── API 키 인증 ───────────────────────────────────────────────────────────────

class ApiKeyAuth:
    """API 키 검증 (환경변수 NEXTSAST_API_KEY 기반)"""

    def __init__(self):
        raw = os.getenv("NEXTSAST_API_KEY", "")
        self._keys = set(k.strip() for k in raw.split(",") if k.strip())
        if not self._keys:
            default_key = "dev-" + hashlib.sha256(b"nextsast-dev").hexdigest()[:16]
            self._keys.add(default_key)
            # Dev mode: silent (no log output)

    def validate(self, api_key: str) -> bool:
        return api_key in self._keys

    def default_key(self) -> str:
        return next(iter(self._keys))


# ── FastAPI 앱 팩토리 ─────────────────────────────────────────────────────────


import time
import hashlib
import secrets
from collections import defaultdict

# ── Rate Limiter (in-memory) ──────────────────────────────────────────────────
class RateLimiter:
    """간단한 토큰 버킷 방식 Rate Limiter"""
    def __init__(self, max_calls: int = 60, period: int = 60):
        self.max_calls = max_calls
        self.period    = period
        self._calls    = defaultdict(list)

    def is_allowed(self, client_id: str) -> bool:
        now = time.time()
        calls = self._calls[client_id]
        # 윈도우 밖 요청 제거
        self._calls[client_id] = [t for t in calls if now - t < self.period]
        if len(self._calls[client_id]) >= self.max_calls:
            return False
        self._calls[client_id].append(now)
        return True

_rate_limiter = RateLimiter(max_calls=120, period=60)  # 분당 120회

# ── 경로 트래버셜 방어 ────────────────────────────────────────────────────────
def sanitize_path(path: str, base_dir: str = "./") -> Optional[str]:
    """경로 트래버셜 방어 — ../ 등 차단"""
    import os
    if not path:
        return None
    # 절대 경로 정규화
    full = os.path.realpath(os.path.join(base_dir, path))
    base = os.path.realpath(base_dir)
    if not full.startswith(base):
        return None  # 경로 트래버셜 차단
    return full

# ── SQL 인젝션 방어 ───────────────────────────────────────────────────────────
def sanitize_sql_param(value: str) -> str:
    """SQL 파라미터 기본 검증"""
    if not isinstance(value, str):
        return str(value)
    # 위험 패턴 제거
    dangerous = ["'","--",";","/*","*/","xp_","UNION","DROP","INSERT","DELETE","UPDATE"]
    for d in dangerous:
        if d.lower() in value.lower():
            return ""
    return value[:500]

def create_app(
    db_path:    str  = "",
    output_dir: str  = "./nextsast-api-results",
    debug:      bool = False,
) -> Any:
    """
    FastAPI 앱 생성

    Args:
        db_path:    CVE DB 경로 (없으면 CVE 기능 비활성)
        output_dir: 스캔 결과 저장 디렉토리
        debug:      디버그 모드
    """
    if not FASTAPI_AVAILABLE:
        raise RuntimeError(
            "FastAPI 미설치. 설치 후 재시작:\n"
            "  pip install fastapi uvicorn --break-system-packages"
        )

    app     = FastAPI(
        title       = "NextSAST v7.1 API",
        description = "AI 기반 SAST/SCA 보안 스캐너 REST API",
        version     = "7.1.0",
        docs_url    = "/docs",
        redoc_url   = "/redoc",
    )
    auth    = ApiKeyAuth()
    registry = JobRegistry()
    out_dir  = Path(output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    # CORS
    app.add_middleware(
        CORSMiddleware,
        # 기본은 교차 출처를 열지 않는다 — API 키가 오가는 자리라 `*` 를 기본값으로 두지 않는다
        # (KISA-6-01 · CWE-942). 여러 출처를 열려면 NEXTSAST_ALLOWED_ORIGINS="https://a,https://b".
        allow_origins  = _cors_origins(),
        allow_methods  = ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers  = ["X-API-Key", "Content-Type", "Authorization"],
    )

    # ── 인증 헬퍼 ────────────────────────────────────────────────────────────

    def _require_auth(x_api_key: str = Header(...)):
        if not auth.validate(x_api_key):
            raise HTTPException(status_code=401, detail="Invalid API key")

    # ── 헬스체크 ─────────────────────────────────────────────────────────────

    @app.get("/api/v1/health", tags=["System"])
    async def health():
        return {
            "status":    "ok",
            "version":   "7.1.0",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "fastapi":   FASTAPI_AVAILABLE,
            "db":        bool(db_path and Path(db_path).exists()),
        }

    # ── 서버 통계 ─────────────────────────────────────────────────────────────

    @app.get("/api/v1/stats", tags=["System"])
    async def stats(x_api_key: str = Header(...)):
        _require_auth(x_api_key)
        jobs = registry.list_recent(500)
        return {
            "total_jobs": len(jobs),
            "by_status": {
                s: sum(1 for j in jobs if j.status == s)
                for s in ("PENDING", "RUNNING", "DONE", "ERROR")
            },
            "by_type": {
                t: sum(1 for j in jobs if j.job_type == t)
                for t in ("sast", "sca")
            },
            "total_findings": sum(len(j.findings) for j in jobs),
        }

    # ── SAST 스캔 ─────────────────────────────────────────────────────────────

    @app.post("/api/v1/scan/sast", tags=["Scan"])
    async def sast_scan(
        req: SastScanRequest,
        background_tasks: BackgroundTasks,
        x_api_key: str = Header(...),
    ):
        _require_auth(x_api_key)
        if not Path(req.path).exists():
            raise HTTPException(status_code=400, detail=f"경로 없음: {req.path}")

        job = registry.create("sast", req.path)
        background_tasks.add_task(_run_sast, job, req, out_dir)
        return {
            "job_id":   job.job_id,
            "status":   "PENDING",
            "message":  "SAST 스캔이 시작되었습니다.",
            "poll_url": f"/api/v1/scan/{job.job_id}",
        }

    # ── SCA 스캔 ──────────────────────────────────────────────────────────────

    @app.post("/api/v1/scan/sca", tags=["Scan"])
    async def sca_scan(
        req: ScaScanRequest,
        background_tasks: BackgroundTasks,
        x_api_key: str = Header(...),
    ):
        _require_auth(x_api_key)
        path = req.image or req.path
        if not req.image and not Path(req.path).exists():
            raise HTTPException(status_code=400, detail=f"경로 없음: {req.path}")

        job = registry.create("sca", path)
        background_tasks.add_task(_run_sca, job, req, db_path)
        return {
            "job_id":   job.job_id,
            "status":   "PENDING",
            "message":  "SCA 스캔이 시작되었습니다.",
            "poll_url": f"/api/v1/scan/{job.job_id}",
        }

    # ── 스캔 결과 조회 ────────────────────────────────────────────────────────

    @app.get("/api/v1/scan/{job_id}", tags=["Scan"])
    async def get_scan(job_id: str, x_api_key: str = Header(...)):
        _require_auth(x_api_key)
        job = registry.get(job_id)
        if not job:
            raise HTTPException(status_code=404, detail=f"잡 없음: {job_id}")

        n_crit = sum(1 for f in job.findings
                     if (f.get("severity") or "").upper() == "CRITICAL")
        n_high = sum(1 for f in job.findings
                     if (f.get("severity") or "").upper() == "HIGH")

        return ScanJobStatus(
            job_id      = job.job_id,
            status      = job.status,
            created_at  = job.created_at,
            finished_at = job.finished_at,
            exit_code   = job.exit_code,
            path        = job.path,
            findings    = len(job.findings),
            critical    = n_crit,
            high        = n_high,
            error       = job.error,
        )

    @app.get("/api/v1/scan/{job_id}/findings", tags=["Scan"])
    async def get_findings(
        job_id:   str,
        severity: Optional[str] = None,
        limit:    int = 100,
        x_api_key: str = Header(...),
    ):
        _require_auth(x_api_key)
        job = registry.get(job_id)
        if not job:
            raise HTTPException(status_code=404, detail=f"잡 없음: {job_id}")

        findings = job.findings
        if severity:
            findings = [f for f in findings
                        if (f.get("severity") or "").upper() == severity.upper()]
        return {
            "job_id":   job_id,
            "total":    len(findings),
            "findings": findings[:limit],
        }

    @app.get("/api/v1/scan/{job_id}/report",  tags=["Scan"])
    async def get_report(job_id: str, x_api_key: str = Header(...)):
        _require_auth(x_api_key)
        job = registry.get(job_id)
        if not job:
            raise HTTPException(status_code=404, detail=f"잡 없음: {job_id}")
        if job.status != "DONE":
            return HTMLResponse(
                content=f"<h2>스캔 {job.status} 중...</h2>",
                status_code=202,
            )
        if not job.report_html:
            return HTMLResponse(content="<h2>리포트 없음</h2>", status_code=404)
        return HTMLResponse(content=job.report_html)

    @app.get("/api/v1/scan/{job_id}/isms", tags=["Scan"])
    async def get_isms(job_id: str, x_api_key: str = Header(...)):
        _require_auth(x_api_key)
        job = registry.get(job_id)
        if not job:
            raise HTTPException(status_code=404, detail=f"잡 없음: {job_id}")
        if job.status != "DONE":
            raise HTTPException(status_code=202, detail="스캔 진행 중")

        try:
            from compliance.isms_mapper import ISMSMapper
            mapper  = ISMSMapper()
            report  = mapper.analyze(job.findings, scan_id=job_id)
            return mapper.to_dict(report)
        except Exception as e:
            raise HTTPException(status_code=500, detail=_error_detail(e)) from e

    # ── CVE 조회 ──────────────────────────────────────────────────────────────

    @app.get("/api/v1/cve/{cve_id}", tags=["CVE"])
    async def get_cve(cve_id: str, x_api_key: str = Header(...)):
        _require_auth(x_api_key)
        if not (db_path and Path(db_path).exists()):
            raise HTTPException(status_code=503, detail="CVE DB 없음")
        try:
            from cve_pipeline.cve_db import CVEDatabase
            db  = CVEDatabase(db_path)
            row = db.get_cve(cve_id.upper())
            db.close()
            if not row:
                raise HTTPException(status_code=404, detail=f"{cve_id} 없음")
            return row
        except HTTPException:
            raise
        except Exception as e:
            raise HTTPException(status_code=500, detail=_error_detail(e)) from e

    @app.get("/api/v1/cve/search", tags=["CVE"])
    async def search_cve(
        q:        str,
        severity: Optional[str] = None,
        kev:      Optional[bool] = None,
        limit:    int = 50,
        x_api_key: str = Header(...),
    ):
        _require_auth(x_api_key)
        if not (db_path and Path(db_path).exists()):
            raise HTTPException(status_code=503, detail="CVE DB 없음")
        try:
            from cve_pipeline.cve_db import CVEDatabase
            db   = CVEDatabase(db_path)
            rows = db.search(q, severity=severity, is_kev=kev, limit=limit)
            db.close()
            return {"query": q, "count": len(rows), "results": rows}
        except Exception as e:
            raise HTTPException(status_code=500, detail=_error_detail(e)) from e

    # ── KISA 경보단계 ─────────────────────────────────────────────────────────

    @app.get("/api/v1/kisa/alerts", tags=["KISA"])
    async def kisa_alerts(x_api_key: str = Header(...)):
        _require_auth(x_api_key)
        try:
            from kisa.kisa_db import KISADatabase
            if not (db_path and Path(db_path).exists()):
                return {"alert_level": "정상", "source": "default"}
            kdb   = KISADatabase(db_path)
            level = kdb.get_current_alert_level() or "정상"
            stats = kdb.get_stats()
            kdb.close()
            return {
                "alert_level":   level,
                "total_notices": stats.get("total_notices", 0),
                "emergency":     stats.get("emergency_count", 0),
                "recent_7days":  stats.get("recent_7days", 0),
                "timestamp":     datetime.now(timezone.utc).isoformat(),
            }
        except Exception as e:
            return _api_error(e, alert_level="정상")

    @app.get("/api/v1/kisa/notices", tags=["KISA"])
    async def kisa_notices(
        limit: int = 20,
        urgency: Optional[str] = None,
        x_api_key: str = Header(...),
    ):
        _require_auth(x_api_key)
        try:
            from kisa.kisa_db import KISADatabase
            if not (db_path and Path(db_path).exists()):
                return {"notices": [], "total": 0}
            kdb     = KISADatabase(db_path)
            notices = kdb.get_recent_notices(limit=limit, urgency=urgency)
            kdb.close()
            return {"total": len(notices), "notices": notices}
        except Exception as e:
            raise HTTPException(status_code=500, detail=_error_detail(e)) from e

    # ── ISMS-P 준수율 ─────────────────────────────────────────────────────────

    @app.get("/api/v1/compliance/isms", tags=["Compliance"])
    async def isms_compliance(
        job_id: Optional[str] = None,
        x_api_key: str = Header(...),
    ):
        _require_auth(x_api_key)
        findings: List[Dict] = []
        if job_id:
            job = registry.get(job_id)
            if job and job.status == "DONE":
                findings = job.findings
        try:
            from compliance.isms_mapper import ISMSMapper
            mapper = ISMSMapper()
            report = mapper.analyze(findings, scan_id=job_id or "latest")
            return mapper.to_dict(report)
        except Exception as e:
            raise HTTPException(status_code=500, detail=_error_detail(e)) from e

    # ── CI/CD 생성 ────────────────────────────────────────────────────────────

    @app.post("/api/v1/ci/generate", tags=["CI/CD"])
    async def ci_generate(req: CIGenerateRequest, x_api_key: str = Header(...)):
        _require_auth(x_api_key)
        try:
            from ci.ci_integrator import CIIntegrator, PipelineConfig
            cfg = PipelineConfig(
                project_name     = req.project_name,
                scan_path        = req.scan_path,
                severity_gate    = req.severity_gate,
                enable_sca       = req.enable_sca,
                enable_kisa_sync = req.enable_kisa_sync,
                notify_slack     = req.notify_slack,
                docker_image     = req.docker_image,
            )
            ci       = CIIntegrator()
            platform = req.platform

            if platform == "all":
                results = {p: ci.generate(p, cfg) for p in ci.list_platforms()}
                return {
                    "platforms": list(results.keys()),
                    "files":     {p: {"filename": ci.get_filename(p), "content": c}
                                  for p, c in results.items()},
                }
            else:
                content = ci.generate(platform, cfg)
                return {
                    "platform": platform,
                    "filename": ci.get_filename(platform),
                    "content":  content,
                }
        except ValueError as e:
            raise HTTPException(status_code=400, detail=_error_detail(e)) from e
        except Exception as e:
            raise HTTPException(status_code=500, detail=_error_detail(e)) from e

    # ── 잡 목록 ───────────────────────────────────────────────────────────────

    @app.get("/api/v1/scan", tags=["Scan"])
    async def list_scans(limit: int = 20, x_api_key: str = Header(...)):
        _require_auth(x_api_key)
        jobs = registry.list_recent(limit)
        return {
            "total": len(jobs),
            "jobs": [
                {
                    "job_id":      j.job_id,
                    "type":        j.job_type,
                    "status":      j.status,
                    "path":        j.path,
                    "created_at":  j.created_at,
                    "findings":    len(j.findings),
                    "exit_code":   j.exit_code,
                }
                for j in jobs
            ],
        }

    # ── v7.1: Ultra Rules 엔드포인트 ────────────────────────────────────────
    @app.get("/api/v1/rules/stats", tags=["Rules-v7"])
    async def rules_stats():
        """Ultra Rules Engine 통계 (89개 규칙 / 343패턴)"""
        try:
            from rules.world_class import get_ultra_engine
            eng = get_ultra_engine()  # 135개 규칙 / 504패턴
            return {"version": "7.1.0", "engine": "ultra-rules", **eng.stats()}
        except ImportError:
            return {"error": "Ultra Rules 모듈 미설치"}

    @app.post("/api/v1/scan/ultra", tags=["Rules-v7"])
    async def ultra_scan(request: dict):
        """Ultra Rules 직접 스캔 — 코드 텍스트 입력"""
        code = request.get("code", "")
        language = request.get("language", "python")
        filepath = request.get("filepath", "input.py")
        if not code:
            return {"error": "code 필드 필수"}
        try:
            from rules.world_class import get_ultra_engine
            eng = get_ultra_engine()
            findings = eng.scan_text(code, language, filepath)
            by_sev: dict = {}
            for f in findings:
                s = f.get("severity","INFO")
                by_sev[s] = by_sev.get(s, 0) + 1
            return {
                "total": len(findings),
                "by_severity": by_sev,
                "findings": findings[:50],
                "engine": "ultra-rules-v7",
            }
        except Exception as e:
            return _api_error(e)

    # ── v7.0: 정부기관 인텔리전스 엔드포인트 ────────────────────────────────
    @app.get("/api/v1/intel/kr-gov/stats", tags=["Intelligence-v7"])
    async def kr_gov_stats():
        """대한민국 정부기관 수집 통계 (NIS·MSIT·MOIS·PIPC·MOJ·SPO·NPA·Courts)"""
        try:
            from global_intel.collectors.kr_gov.kr_gov_collector import (
                KRGovCollector, KR_GOV_FEEDS, KR_SECURITY_LAWS, KR_COURT_PRECEDENTS
            )
            collector = KRGovCollector()
            return {
                **collector.stats(),
                "feeds": [{"id": f["id"], "agency": f["agency"],
                           "name": f["name"], "category": f["category"]}
                          for f in KR_GOV_FEEDS],
                "laws_count": len(KR_SECURITY_LAWS),
                "precedents_count": len(KR_COURT_PRECEDENTS),
            }
        except Exception as e:
            return _api_error(e)

    @app.post("/api/v1/intel/kr-gov/collect", tags=["Intelligence-v7"])
    async def kr_gov_collect(request: dict = None):
        """정부기관 정보 수집 트리거"""
        request = request or {}
        agencies = request.get("agencies", None)
        priority = request.get("priority_max", 2)
        try:
            from global_intel.collectors.kr_gov.kr_gov_collector import KRGovCollector
            collector = KRGovCollector()
            result = collector.collect_all(agencies=agencies, priority_max=priority)
            return result
        except Exception as e:
            return _api_error(e)

    @app.get("/api/v1/intel/kr-gov/decisions", tags=["Intelligence-v7"])
    async def kr_gov_decisions(days: int = 30):
        """최근 처분사례·판례 조회 (PIPC 과징금, 대법원 판례)"""
        try:
            from global_intel.collectors.kr_gov.kr_gov_collector import KRGovCollector
            collector = KRGovCollector()
            decisions = collector.get_recent_decisions(days=days)
            return {"total": len(decisions), "decisions": decisions}
        except Exception as e:
            return _api_error(e)

    @app.get("/api/v1/intel/kr-gov/laws/{law_name}", tags=["Intelligence-v7"])
    async def get_law_info(law_name: str):
        """한국 정보보호 법령 상세 조회"""
        try:
            from global_intel.collectors.kr_gov.kr_gov_collector import KRGovCollector
            collector = KRGovCollector()
            law = collector.get_law_info(law_name)
            if law:
                return law
            return {"error": f"법령 없음: {law_name}"}
        except Exception as e:
            return _api_error(e)

    @app.get("/api/v1/intel/kr-gov/precedents/{pattern}", tags=["Intelligence-v7"])
    async def get_precedents(pattern: str):
        """보안 패턴 관련 판례 조회 (sql_injection, ransomware 등)"""
        try:
            from global_intel.collectors.kr_gov.kr_gov_collector import KRGovCollector
            collector = KRGovCollector()
            prec = collector.get_related_precedents(pattern)
            return {"pattern": pattern, "total": len(prec), "precedents": prec}
        except Exception as e:
            return _api_error(e)

    # ── v7.0: 글로벌 취약점 인텔리전스 엔드포인트 ────────────────────────────
    @app.get("/api/v1/intel/global/stats", tags=["Intelligence-v7"])
    async def global_intel_stats():
        """전 세계 33개국 취약점 인텔리전스 통계"""
        try:
            from global_intel.collectors.global_vuln_collector import (
                GlobalVulnCollector, GLOBAL_FEEDS
            )
            collector = GlobalVulnCollector()
            return {
                **collector.stats(),
                "feeds": [{"id": f["id"], "country": f["country"],
                           "org": f["org"], "name": f["name"]}
                          for f in GLOBAL_FEEDS],
            }
        except Exception as e:
            return _api_error(e)

    @app.post("/api/v1/intel/global/collect", tags=["Intelligence-v7"])
    async def global_collect(request: dict = None):
        """글로벌 취약점 수집 트리거 (33개국 피드)"""
        request = request or {}
        countries = request.get("countries", None)
        priority = request.get("priority_max", 2)
        try:
            from global_intel.collectors.global_vuln_collector import GlobalVulnCollector
            collector = GlobalVulnCollector()
            result = collector.collect_all(countries=countries, priority_max=priority)
            return result
        except Exception as e:
            return _api_error(e)

    @app.get("/api/v1/intel/global/cve/{cve_id}", tags=["Intelligence-v7"])
    async def global_cve_search(cve_id: str):
        """글로벌 인텔리전스 DB에서 CVE 검색"""
        try:
            from global_intel.collectors.global_vuln_collector import GlobalVulnCollector
            collector = GlobalVulnCollector()
            items = collector.search_cve(cve_id)
            return {"cve_id": cve_id, "total": len(items), "items": items}
        except Exception as e:
            return _api_error(e)

    @app.get("/api/v1/intel/global/exploited", tags=["Intelligence-v7"])
    async def global_exploited(days: int = 30):
        """실제 악용 확인 취약점 목록 (CISA KEV 기반)"""
        try:
            from global_intel.collectors.global_vuln_collector import GlobalVulnCollector
            collector = GlobalVulnCollector()
            items = collector.get_exploited(days=days)
            return {"total": len(items), "days": days, "exploited": items}
        except Exception as e:
            return _api_error(e)

    # ── v7.0: KISA v2 엔드포인트 ─────────────────────────────────────────────
    @app.get("/api/v1/intel/kisa/stats", tags=["Intelligence-v7"])
    async def kisa_v2_stats():
        """KISA 보호나라 16채널 수집 통계"""
        try:
            from global_intel.collectors.kisa_collector_v2 import (
                KISACollectorV2, KISA_RSS_CHANNELS
            )
            collector = KISACollectorV2()
            stats = collector.stats()
            alert_level, alert_boost = collector.get_current_alert()
            return {
                **stats,
                "current_alert_level": alert_level,
                "current_alert_boost": alert_boost,
                "channels": [{"id": c["id"], "name": c["name"],
                              "category": c["category"]}
                             for c in KISA_RSS_CHANNELS],
            }
        except Exception as e:
            return _api_error(e)

    @app.get("/api/v1/intel/kisa/alert", tags=["Intelligence-v7"])
    async def kisa_alert_level():
        """KISA 현재 경보단계 + AlertBoost 계수"""
        try:
            from global_intel.collectors.kisa_collector_v2 import KISACollectorV2
            collector = KISACollectorV2()
            level, boost = collector.get_current_alert()
            return {
                "alert_level": level,
                "alert_boost": boost,
                "kr_risk_formula": "KR_RiskScore = RiskScore × AlertBoost + KR_Impact × 0.20",
            }
        except Exception as e:
            return _api_error(e)

    @app.get("/api/v1/intel/kisa/recent", tags=["Intelligence-v7"])
    async def kisa_recent(days: int = 7, category: str = None):
        """KISA 최근 수집 항목"""
        try:
            from global_intel.collectors.kisa_collector_v2 import KISACollectorV2
            collector = KISACollectorV2()
            items = collector.get_recent(days=days, category=category)
            return {"total": len(items), "days": days, "items": items}
        except Exception as e:
            return _api_error(e)

    # ── v7.0: 도구 현황 엔드포인트 ───────────────────────────────────────────
    @app.get("/api/v1/tools/status", tags=["Tools-v7"])
    async def tools_status():
        """17개 오픈소스 도구 설치 현황"""
        try:
            from tools.tool_registry import ToolRegistry
            reg = ToolRegistry()
            return reg.summary()
        except Exception as e:
            return _api_error(e)

    @app.get("/api/v1/tools/install-guide", tags=["Tools-v7"])
    async def tools_install_guide():
        """미설치 도구 설치 가이드"""
        try:
            from tools.tool_registry import ToolRegistry
            reg = ToolRegistry()
            return {"guide": reg.install_guide()}
        except Exception as e:
            return _api_error(e)


    # ── v7.1: 포렌식 수집 엔드포인트 ────────────────────────────────────────
    @app.get("/api/v1/forensic/stats", tags=["Forensic-v7"])
    async def forensic_stats():
        """포렌식 수집 통계 (OS·브라우저·솔루션 통합)"""
        try:
            from forensic import ForensicEngine
            eng = ForensicEngine(base_dir="./forensic_data")
            return eng.stats()
        except Exception as e:
            return _api_error(e)

    @app.post("/api/v1/forensic/collect", tags=["Forensic-v7"])
    async def forensic_collect(request: dict = None):
        """포렌식 수집 트리거 (증분)"""
        request = request or {}
        collectors = request.get("collectors", ["os","browser","solution"])
        incremental = request.get("incremental", True)
        try:
            from forensic import ForensicEngine
            eng = ForensicEngine(base_dir="./forensic_data")
            result = eng.collect_all(incremental=incremental, collectors=collectors)
            return {k: v for k, v in result.items() if k != "results"}
        except Exception as e:
            return _api_error(e)

    @app.get("/api/v1/forensic/critical", tags=["Forensic-v7"])
    async def forensic_critical(hours: int = 24):
        """CRITICAL/HIGH 포렌식 발견 통합 조회"""
        try:
            from forensic import ForensicEngine
            eng = ForensicEngine(base_dir="./forensic_data")
            return eng.get_all_critical(hours=hours)
        except Exception as e:
            return _api_error(e)

    @app.get("/api/v1/forensic/os/findings", tags=["Forensic-v7"])
    async def forensic_os_findings(severity: str = None, hours: int = 24):
        """OS 로그 보안 발견 조회"""
        try:
            from forensic.collectors.os_log_collector import OSLogCollector
            c = OSLogCollector(db_path="./forensic_data/forensic_os.db")
            return {"findings": c.get_findings(severity=severity, hours=hours)}
        except Exception as e:
            return _api_error(e)

    @app.get("/api/v1/forensic/browser/suspicious", tags=["Forensic-v7"])
    async def forensic_browser_suspicious(min_severity: str = "HIGH"):
        """브라우저 의심 방문 기록 조회"""
        try:
            from forensic.collectors.browser_collector import BrowserCollector
            c = BrowserCollector(db_path="./forensic_data/forensic_browser.db")
            return {
                "history":  c.get_suspicious_history(min_severity=min_severity),
                "cookies":  c.get_sensitive_cookies(),
                "downloads": c.get_suspicious_downloads(),
                "stats":    c.stats(),
            }
        except Exception as e:
            return _api_error(e)

    @app.get("/api/v1/forensic/solution/findings", tags=["Forensic-v7"])
    async def forensic_solution_findings(hours: int = 24,
                                          solution_id: str = None):
        """보안솔루션·프로그램 로그 탐지 결과"""
        try:
            from forensic.collectors.solution_log_collector import SolutionLogCollector
            c = SolutionLogCollector(db_path="./forensic_data/forensic_solution.db")
            if solution_id:
                return {"findings": c.get_by_solution(solution_id)}
            return {
                "critical_high": c.get_critical_findings(hours=hours),
                "stats": c.stats(),
            }
        except Exception as e:
            return _api_error(e)

    @app.get("/api/v1/forensic/solution/catalog", tags=["Forensic-v7"])
    async def forensic_solution_catalog():
        """수집 대상 솔루션 카탈로그 (31개+)"""
        try:
            from forensic.collectors.solution_log_collector import SOLUTION_CATALOG
            return {
                "total": len(SOLUTION_CATALOG),
                "catalog": [
                    {"id": s["id"], "name": s["name"],
                     "category": s["category"], "priority": s.get("priority",3)}
                    for s in SOLUTION_CATALOG
                ]
            }
        except Exception as e:
            return _api_error(e)

    @app.post("/api/v1/forensic/schedule/start", tags=["Forensic-v7"])
    async def forensic_schedule_start(request: dict = None):
        """증분 수집 스케줄러 시작"""
        request = request or {}
        intervals = request.get("intervals", {1:60,2:300,3:900,4:3600})
        try:
            from forensic.collectors.incremental_scheduler import ForensicScheduler
            scheduler = ForensicScheduler(
                base_dir="./forensic_data",
                intervals={int(k): v for k,v in intervals.items()}
            )
            scheduler.start(daemon=True)
            return {"status": "started", "intervals": scheduler.intervals}
        except Exception as e:
            return _api_error(e)

    @app.get("/api/v1/forensic/schedule/stats", tags=["Forensic-v7"])
    async def forensic_schedule_stats():
        """스케줄러 실행 통계"""
        try:
            from forensic.collectors.incremental_scheduler import ForensicScheduler
            s = ForensicScheduler(base_dir="./forensic_data")
            return s.stats()
        except Exception as e:
            return _api_error(e)


    @app.get("/api/v1/forensic/timeline", tags=["Forensic-v7"])
    async def forensic_timeline(hours: int = 72, severity: str = "MEDIUM"):
        """포렌식 타임라인 (OS·브라우저·솔루션 통합, MITRE ATT&CK 매핑)"""
        try:
            from forensic import ForensicEngine
            eng = ForensicEngine(base_dir="./forensic_data")
            result = eng.get_timeline(hours=hours)
            return result
        except Exception as e:
            return _api_error(e)

    @app.post("/api/v1/forensic/timeline/report", tags=["Forensic-v7"])
    async def forensic_timeline_report():
        """포렌식 타임라인 HTML 리포트 생성"""
        try:
            from forensic import ForensicEngine
            eng = ForensicEngine(base_dir="./forensic_data")
            out = "./forensic_data/output/timeline_report.html"
            result = eng.get_timeline(output_path=out)
            return {"report_path": out, **result}
        except Exception as e:
            return _api_error(e)

    @app.get("/api/v1/forensic/analysis/advanced", tags=["Forensic-v7"])
    async def forensic_advanced_analysis():
        """고급 로그 패턴 분석 (브루트포스·스캔도구·유출징후·래터럴무브먼트)"""
        try:
            from forensic import ForensicEngine
            eng = ForensicEngine(base_dir="./forensic_data")
            return eng.run_advanced_analysis()
        except Exception as e:
            return _api_error(e)

    @app.get("/api/v1/forensic/analysis/brute-force", tags=["Forensic-v7"])
    async def forensic_brute_force(threshold: int = 10):
        """브루트포스 공격 IP 탐지"""
        try:
            from forensic.analyzers import LogPatternAnalyzer
            a = LogPatternAnalyzer(base_dir="./forensic_data")
            return {"results": a.detect_brute_force(threshold=threshold)}
        except Exception as e:
            return _api_error(e)

    @app.get("/api/v1/forensic/analysis/exfiltration", tags=["Forensic-v7"])
    async def forensic_exfiltration():
        """데이터 유출 징후 탐지"""
        try:
            from forensic.analyzers import LogPatternAnalyzer
            a = LogPatternAnalyzer(base_dir="./forensic_data")
            return {"results": a.detect_data_exfiltration()}
        except Exception as e:
            return _api_error(e)


    @app.get("/api/v1/forensic/export/sarif", tags=["Forensic-v7"])
    async def forensic_export_sarif():
        """포렌식 + 코드 스캔 결과 통합 SARIF 2.1.0 내보내기"""
        try:
            from forensic import ForensicEngine
            from reports.sarif import save_forensic_sarif
            import tempfile, os, json
            eng = ForensicEngine(base_dir="./forensic_data")
            findings = eng.solution.get_critical_findings(hours=168)
            with tempfile.NamedTemporaryFile(suffix=".sarif", delete=False) as t:
                tmp = t.name
            save_forensic_sarif(findings, tmp, {"tool":"NextSAST-v7.1"})
            with open(tmp) as f:
                sarif = json.load(f)
            os.unlink(tmp)
            return sarif
        except Exception as e:
            return _api_error(e)

    @app.post("/api/v1/forensic/notify", tags=["Forensic-v7"])
    async def forensic_notify(request: dict = None):
        """CRITICAL/HIGH 탐지 결과 알림 발송 (이메일·Slack·Webhook)"""
        request = request or {}
        try:
            from forensic import ForensicEngine
            from forensic.reporters import NotificationReporter
            eng = ForensicEngine(base_dir="./forensic_data")
            findings = eng.solution.get_critical_findings(
                hours=request.get("hours", 24))
            nr = NotificationReporter(config=request.get("config",{}))
            result = nr.notify(findings, source="NextSAST-API")
            return result
        except Exception as e:
            return _api_error(e)

    @app.post("/api/v1/forensic/evidence-report", tags=["Forensic-v7"])
    async def forensic_evidence_report(request: dict = None):
        """법적 증거 체인 보고서 생성 (개인정보보호법·정보통신기반보호법)"""
        request = request or {}
        try:
            from forensic import ForensicEngine
            from forensic.reporters import NotificationReporter
            eng = ForensicEngine(base_dir="./forensic_data")
            findings = eng.solution.get_critical_findings(hours=720)
            nr = NotificationReporter()
            out = "./forensic_data/output/evidence_report.json"
            import os; os.makedirs("./forensic_data/output", exist_ok=True)
            path = nr.generate_evidence_report(
                findings, out,
                investigator=request.get("investigator",""),
                case_number=request.get("case_number",""),
            )
            import json
            with open(path) as f:
                return json.load(f)
        except Exception as e:
            return _api_error(e)


    @app.post("/api/v1/forensic/epss/prioritize", tags=["Forensic-v7"])
    async def forensic_epss_prioritize(request: dict = None):
        """EPSS+KEV 기반 발견 목록 우선순위화"""
        request = request or {}
        try:
            from forensic import ForensicEngine
            from cve_pipeline.epss_scorer import EPSSScorer
            eng = ForensicEngine(base_dir="./forensic_data")
            findings = eng.solution.get_critical_findings(hours=168)
            scorer = EPSSScorer()
            scorer.load_kev()
            kr_boost = float(request.get("kr_boost", 1.0))
            prioritized = scorer.prioritize_findings(findings, kr_boost)
            return {
                "count": len(prioritized),
                "top10": prioritized[:10],
                "stats": scorer.stats(),
            }
        except Exception as e:
            return _api_error(e)

    @app.get("/api/v1/forensic/epss/stats", tags=["Forensic-v7"])
    async def forensic_epss_stats():
        """EPSS 캐시·KEV 통계"""
        try:
            from cve_pipeline.epss_scorer import EPSSScorer
            scorer = EPSSScorer()
            return scorer.stats()
        except Exception as e:
            return _api_error(e)

    @app.post("/api/v1/forensic/tickets/create", tags=["Forensic-v7"])
    async def forensic_tickets_create(request: dict = None):
        """취약점 티켓 자동 생성 (GitHub Issues / JIRA / GitLab)"""
        request = request or {}
        try:
            from forensic import ForensicEngine
            from forensic.reporters import TicketCreator
            eng = ForensicEngine(base_dir="./forensic_data")
            findings = eng.solution.get_critical_findings(hours=24)
            tc = TicketCreator(config=request.get("config",{"dry_run":True}))
            return tc.create_tickets(findings, max_tickets=10)
        except Exception as e:
            return _api_error(e)


    # ── v7.1 스캔 비교 엔드포인트 ───────────────────────────────────────────
    @app.post("/api/v1/scan/compare", tags=["Scan"])
    async def scan_compare(request: dict = None):
        """두 스캔 결과 비교 (신규·해결·지속 분류 + HTML 보고서)"""
        request = request or {}
        try:
            from scanner.scan_comparator import ScanComparator
            import os
            cmp = ScanComparator()
            base = request.get("base_findings",[])
            head = request.get("head_findings",[])
            base_label = request.get("base_label","이전")
            head_label = request.get("head_label","현재")
            result = cmp.compare(base, head, base_label, head_label)
            if request.get("generate_report"):
                out = "./forensic_data/output/diff_report.html"
                os.makedirs("./forensic_data/output", exist_ok=True)
                cmp.generate_diff_report(result, out)
                result["report_path"] = out
            return result
        except Exception as e:
            return _api_error(e)

    @app.get("/api/v1/scan/trend/{project}", tags=["Scan"])
    async def scan_trend(project: str = "default"):
        """프로젝트 스캔 추세 조회"""
        try:
            from scanner.scan_comparator import ScanComparator
            cmp = ScanComparator()
            return {"trend": cmp.get_trend(project), "stats": cmp.stats()}
        except Exception as e:
            return _api_error(e)

    # ── v7.1 커스텀 룰 엔드포인트 ───────────────────────────────────────────
    @app.post("/api/v1/rules/custom", tags=["Rules-v7"])
    async def custom_rule_add(request: dict = None):
        """커스텀 보안 룰 등록"""
        if not request:
            return {"error": "rule 데이터 필요"}
        try:
            from scanner.custom_rule_manager import CustomRuleManager
            mgr = CustomRuleManager()
            return mgr.add_rule(request)
        except Exception as e:
            return _api_error(e)

    @app.get("/api/v1/rules/custom", tags=["Rules-v7"])
    async def custom_rule_list(org: str = None, enabled_only: bool = False):
        """커스텀 룰 목록 조회"""
        try:
            from scanner.custom_rule_manager import CustomRuleManager
            mgr = CustomRuleManager()
            return {"rules": mgr.list_rules(org, enabled_only), "stats": mgr.stats()}
        except Exception as e:
            return _api_error(e)

    @app.post("/api/v1/rules/custom/{rule_id}/test", tags=["Rules-v7"])
    async def custom_rule_test(rule_id: str, request: dict = None):
        """커스텀 룰 테스트"""
        request = request or {}
        try:
            from scanner.custom_rule_manager import CustomRuleManager
            mgr = CustomRuleManager()
            return mgr.test_rule(rule_id,
                                  request.get("code",""),
                                  request.get("language","python"))
        except Exception as e:
            return _api_error(e)

    @app.delete("/api/v1/rules/custom/{rule_id}", tags=["Rules-v7"])
    async def custom_rule_delete(rule_id: str):
        """커스텀 룰 삭제"""
        try:
            from scanner.custom_rule_manager import CustomRuleManager
            mgr = CustomRuleManager()
            ok = mgr.delete_rule(rule_id)
            return {"ok": ok, "rule_id": rule_id}
        except Exception as e:
            return _api_error(e)

    @app.get("/api/v1/rules/stats", tags=["Rules-v7"])
    async def rules_stats_all():
        """Ultra Rules + 커스텀 룰 통합 통계"""
        try:
            from rules.world_class import ALL_ULTRA_RULES
            from scanner.custom_rule_manager import CustomRuleManager
            mgr = CustomRuleManager()
            custom_stats = mgr.stats()
            return {
                "ultra_rules": len(ALL_ULTRA_RULES),
                "custom_rules": custom_stats,
                "total": len(ALL_ULTRA_RULES) + custom_stats.get("enabled",0),
            }
        except Exception as e:
            return _api_error(e)


    # ── v7.1 프로젝트·스케줄 엔드포인트 ────────────────────────────────────
    @app.post("/api/v1/projects/orgs", tags=["Projects"])
    async def create_org(request: dict = None):
        """조직 생성"""
        request = request or {}
        try:
            from scanner.project_manager import ProjectManager
            pm = ProjectManager()
            return pm.create_org(
                request.get("org_id",""), request.get("name",""),
                request.get("contact",""), request.get("plan","standard"),
            )
        except Exception as e:
            return _api_error(e)

    @app.post("/api/v1/projects", tags=["Projects"])
    async def create_project(request: dict = None):
        """프로젝트 생성"""
        request = request or {}
        try:
            from scanner.project_manager import ProjectManager
            pm = ProjectManager()
            return pm.create_project(
                request.pop("project_id",""), request.pop("org_id",""),
                request.pop("name",""), **request,
            )
        except Exception as e:
            return _api_error(e)

    @app.get("/api/v1/projects", tags=["Projects"])
    async def list_projects(org_id: str = None):
        """프로젝트 목록"""
        try:
            from scanner.project_manager import ProjectManager
            pm = ProjectManager()
            return {"projects": pm.list_projects(org_id), "stats": pm.stats()}
        except Exception as e:
            return _api_error(e)

    @app.get("/api/v1/projects/{project_id}/history", tags=["Projects"])
    async def project_scan_history(project_id: str, limit: int = 20):
        """프로젝트 스캔 이력"""
        try:
            from scanner.project_manager import ProjectManager
            pm = ProjectManager()
            return {"history": pm.get_scan_history(project_id, limit)}
        except Exception as e:
            return _api_error(e)

    @app.get("/api/v1/projects/dashboard", tags=["Projects"])
    async def projects_dashboard():
        """전체 프로젝트 대시보드"""
        try:
            from scanner.project_manager import ProjectManager
            pm = ProjectManager()
            return pm.get_dashboard()
        except Exception as e:
            return _api_error(e)

    # ── v7.1 위협 헌팅 엔드포인트 ──────────────────────────────────────────
    @app.post("/api/v1/hunt/run", tags=["ThreatHunt"])
    async def hunt_run(request: dict = None):
        """위협 헌팅 쿼리 실행 (전체 또는 특정 전술)"""
        request = request or {}
        try:
            from scanner.threat_hunt_library import ThreatHuntLibrary
            lib = ThreatHuntLibrary(base_dir="./forensic_data")
            tactics = request.get("tactics")
            min_sev = request.get("min_severity","HIGH")
            return lib.run_all(tactics=tactics, min_severity=min_sev)
        except Exception as e:
            return _api_error(e)

    @app.get("/api/v1/hunt/queries", tags=["ThreatHunt"])
    async def hunt_list_queries():
        """위협 헌팅 쿼리 목록"""
        try:
            from scanner.threat_hunt_library import ThreatHuntLibrary
            lib = ThreatHuntLibrary(base_dir="./forensic_data")
            return {"queries": lib.list_queries(), "stats": lib.stats()}
        except Exception as e:
            return _api_error(e)

    @app.get("/api/v1/hunt/queries/{query_id}", tags=["ThreatHunt"])
    async def hunt_run_query(query_id: str):
        """특정 위협 헌팅 쿼리 실행"""
        try:
            from scanner.threat_hunt_library import ThreatHuntLibrary
            lib = ThreatHuntLibrary(base_dir="./forensic_data")
            r = lib.run_query_by_id(query_id)
            if r is None:
                return {"error": f"쿼리 없음: {query_id}"}
            return r
        except Exception as e:
            return _api_error(e)

    @app.post("/api/v1/hunt/queries/custom", tags=["ThreatHunt"])
    async def hunt_add_custom_query(request: dict = None):
        """사용자 정의 위협 헌팅 쿼리 등록"""
        if not request:
            return {"error": "쿼리 데이터 필요"}
        try:
            from scanner.threat_hunt_library import ThreatHuntLibrary
            lib = ThreatHuntLibrary(base_dir="./forensic_data")
            return lib.add_custom_query(request)
        except Exception as e:
            return _api_error(e)

    @app.get("/api/v1/hunt/history", tags=["ThreatHunt"])
    async def hunt_history(limit: int = 50):
        """위협 헌팅 실행 이력"""
        try:
            from scanner.threat_hunt_library import ThreatHuntLibrary
            lib = ThreatHuntLibrary(base_dir="./forensic_data")
            return {"history": lib.get_history(limit)}
        except Exception as e:
            return _api_error(e)


    # ── v7.1 패치 제안 엔드포인트 ─────────────────────────────────────────
    @app.post("/api/v1/remediation/advice", tags=["Remediation"])
    async def remediation_advice(request: dict = None):
        """발견 항목별 패치 제안"""
        request = request or {}
        try:
            from scanner.remediation_advisor import RemediationAdvisor
            advisor = RemediationAdvisor()
            finding = request.get("finding",{})
            language = request.get("language")
            return advisor.get_advice(finding, language)
        except Exception as e:
            return _api_error(e)

    @app.post("/api/v1/remediation/plan", tags=["Remediation"])
    async def remediation_plan(request: dict = None):
        """전체 취약점 조치 로드맵"""
        request = request or {}
        try:
            from scanner.remediation_advisor import RemediationAdvisor
            advisor = RemediationAdvisor()
            findings = request.get("findings",[])
            return advisor.build_remediation_plan(findings)
        except Exception as e:
            return _api_error(e)

    @app.post("/api/v1/remediation/pr", tags=["Remediation"])
    async def remediation_create_pr(request: dict = None):
        """GitHub PR 초안 자동 생성"""
        request = request or {}
        try:
            from scanner.remediation_advisor import RemediationAdvisor
            config = request.get("config",{"dry_run":True})
            advisor = RemediationAdvisor(config=config)
            findings = request.get("findings",[])
            return advisor.create_remediation_pr(
                findings,
                branch=request.get("branch","security/nextsast-fixes"),
                title=request.get("title"),
            )
        except Exception as e:
            return _api_error(e)

    @app.get("/api/v1/remediation/rules", tags=["Remediation"])
    async def remediation_rules():
        """패치 제안 데이터베이스 목록"""
        try:
            from scanner.remediation_advisor import REMEDIATION_DB
            return {
                "count": len(REMEDIATION_DB),
                "rules": [
                    {"key": k, "title": v["title"],
                     "isms": v.get("isms",""),
                     "languages": list(v.get("patches",{}).keys()),
                     "priority": v.get("priority",3)}
                    for k,v in REMEDIATION_DB.items()
                ],
            }
        except Exception as e:
            return _api_error(e)


    # ── v7.1 패치 제안 엔드포인트 ───────────────────────────────────────────
    @app.post("/api/v1/remediation/suggest", tags=["Remediation"])
    async def remediation_suggest(request: dict = None):
        """취약점별 패치 제안 생성"""
        request = request or {}
        try:
            from scanner.remediation_advisor import RemediationAdvisor
            advisor = RemediationAdvisor(config={"dry_run": True})
            findings = request.get("findings", [])
            plan = advisor.build_remediation_plan(findings)
            return plan
        except Exception as e:
            return _api_error(e)

    @app.post("/api/v1/remediation/pr", tags=["Remediation"])
    async def remediation_create_pr_v2(request: dict = None):
        """패치 제안 GitHub PR 자동 생성 (dry_run 기본)"""
        request = request or {}
        try:
            from scanner.remediation_advisor import RemediationAdvisor
            config = request.get("config", {"dry_run": True})
            advisor = RemediationAdvisor(config=config)
            findings = request.get("findings", [])
            return advisor.create_remediation_pr(findings)
        except Exception as e:
            return _api_error(e)

    @app.post("/api/v1/remediation/report", tags=["Remediation"])
    async def remediation_report(request: dict = None):
        """패치 제안 Markdown 보고서 생성"""
        request = request or {}
        try:
            from scanner.remediation_advisor import RemediationAdvisor
            import os
            advisor = RemediationAdvisor()
            findings = request.get("findings", [])
            out = "./forensic_data/output/patch_report.md"
            os.makedirs("./forensic_data/output", exist_ok=True)
            advisor.generate_markdown_report(findings, out)
            with open(out, encoding="utf-8") as f:
                return {"report": f.read()[:10000], "path": out}
        except Exception as e:
            return _api_error(e)


    # ── v7.1 사용자 데이터 수집 엔드포인트 ──────────────────────────────────
    @app.post("/api/v1/forensic/userdata/collect", tags=["Forensic-v7"])
    async def userdata_collect(request: dict = None):
        """OS별 사용자 계정 AppData·캐시·로그 수집"""
        request = request or {}
        try:
            from forensic.collectors.userdata_collector import UserdataCollector
            uc = UserdataCollector(
                db_path="./forensic_data/forensic_userdata.db",
                output_dir="./forensic_data/output/userdata"
            )
            incremental = request.get("incremental", True)
            result = uc.collect_all(incremental=incremental)
            return {k: v for k, v in result.items() if k != "results"}
        except Exception as e:
            return _api_error(e)

    @app.get("/api/v1/forensic/userdata/sensitive", tags=["Forensic-v7"])
    async def userdata_sensitive(min_severity: str = "HIGH", limit: int = 100):
        """민감 정보 발견 목록 (주민번호·카드번호·AWS키·비밀번호 등)"""
        try:
            from forensic.collectors.userdata_collector import UserdataCollector
            uc = UserdataCollector(db_path="./forensic_data/forensic_userdata.db")
            return {"findings": uc.get_sensitive_findings(min_severity, limit)}
        except Exception as e:
            return _api_error(e)

    @app.get("/api/v1/forensic/userdata/stats", tags=["Forensic-v7"])
    async def userdata_stats():
        """사용자 데이터 수집 통계"""
        try:
            from forensic.collectors.userdata_collector import UserdataCollector
            uc = UserdataCollector(db_path="./forensic_data/forensic_userdata.db")
            return uc.stats()
        except Exception as e:
            return _api_error(e)

    @app.get("/api/v1/forensic/userdata/paths", tags=["Forensic-v7"])
    async def userdata_paths():
        """OS별 수집 대상 경로 목록"""
        try:
            import platform
            from forensic.collectors.userdata_collector import (
                WIN_USER_PATHS, LINUX_USER_PATHS, MACOS_USER_PATHS
            )
            plat = platform.system().lower()
            path_map = {"windows":WIN_USER_PATHS,"linux":LINUX_USER_PATHS,"darwin":MACOS_USER_PATHS}.get(plat,LINUX_USER_PATHS)
            return {
                "platform": plat,
                "paths": {k: {"desc":v.get("desc",""),"priority":v.get("priority",3),"exists":__import__("os").path.exists(v.get("base",""))} for k,v in path_map.items()},
            }
        except Exception as e:
            return _api_error(e)


    # ── v7.1 국제기관 취약점 피드 ───────────────────────────────────────────
    @app.post("/api/v1/intel/agencies/collect", tags=["Intel-v7"])
    async def intl_collect(request: dict = None):
        """18개국 30개+ 기관 취약점 증분 수집"""
        request = request or {}
        try:
            from global_intel.collectors.intl_agency_collector import IntlAgencyCollector
            coll = IntlAgencyCollector()
            r = coll.collect_all(
                priority_max=request.get("priority_max",2),
                incremental=request.get("incremental",True),
            )
            return r
        except Exception as e:
            return _api_error(e)

    @app.get("/api/v1/intel/agencies/catalog", tags=["Intel-v7"])
    async def intl_catalog():
        """수집 대상 기관 카탈로그 (21개)"""
        try:
            from global_intel.collectors.intl_agency_collector import AGENCY_CATALOG, KR_RELEVANCE
            return {
                "total": len(AGENCY_CATALOG),
                "agencies": [
                    {"id":a["id"],"name":a["name"],"country":a["country"],
                     "type":a["type"],"priority":a["priority"],
                     "kr_relevance":KR_RELEVANCE.get(a["country"],1.0)}
                    for a in AGENCY_CATALOG
                ],
            }
        except Exception as e:
            return _api_error(e)

    @app.get("/api/v1/intel/agencies/critical", tags=["Intel-v7"])
    async def intl_critical(hours: int = 24, country: str = None):
        """CRITICAL/HIGH 취약점 (KR 관련성 가중치 정렬)"""
        try:
            from global_intel.collectors.intl_agency_collector import IntlAgencyCollector
            coll = IntlAgencyCollector()
            return {
                "critical": coll.get_critical_items(hours, country),
                "kr_feed":  coll.get_kr_priority_feed(20),
                "stats":    coll.stats(),
            }
        except Exception as e:
            return _api_error(e)

    @app.get("/api/v1/intel/kev/recent", tags=["Intel-v7"])
    async def intl_kev_recent(days: int = 30):
        """CISA KEV 신규 항목 조회"""
        try:
            from global_intel.collectors.intl_agency_collector import IntlAgencyCollector
            coll = IntlAgencyCollector()
            return {"kev_items": coll.get_kev_by_date(days)}
        except Exception as e:
            return _api_error(e)

    @app.get("/api/v1/intel/search/{cve_id}", tags=["Intel-v7"])
    async def intl_search_cve(cve_id: str):
        """CVE ID로 전체 기관 피드 검색"""
        try:
            from global_intel.collectors.intl_agency_collector import IntlAgencyCollector
            coll = IntlAgencyCollector()
            return {"results": coll.search_cve(cve_id)}
        except Exception as e:
            return _api_error(e)

    @app.post("/api/v1/updater/start", tags=["Intel-v7"])
    async def updater_start(request: dict = None):
        """연속 증분 업데이터 시작"""
        request = request or {}
        try:
            from global_intel.collectors.continuous_updater import ContinuousUpdater
            updater = ContinuousUpdater()
            updater.start(daemon=True)
            return {"status":"started","schedule":updater.stats()["schedule"]}
        except Exception as e:
            return _api_error(e)

    @app.get("/api/v1/updater/stats", tags=["Intel-v7"])
    async def updater_stats():
        """연속 업데이터 실행 통계"""
        try:
            from global_intel.collectors.continuous_updater import ContinuousUpdater
            updater = ContinuousUpdater()
            return updater.stats()
        except Exception as e:
            return _api_error(e)

    @app.post("/api/v1/updater/run-once", tags=["Intel-v7"])
    async def updater_run_once(request: dict = None):
        """즉시 1회 전체 수집"""
        request = request or {}
        try:
            from global_intel.collectors.continuous_updater import ContinuousUpdater
            updater = ContinuousUpdater()
            return updater.run_once(priority_max=request.get("priority_max",2))
        except Exception as e:
            return _api_error(e)


    # ── v7.1 VirusTotal 엔드포인트 ──────────────────────────────────────────
    @app.post("/api/v1/vt/scan", tags=["VirusTotal"])
    async def vt_full_scan(request: dict = None):
        """VirusTotal 전체 스캔 (프로세스+포렌식+다운로드)"""
        request = request or {}
        try:
            from forensic.collectors.virustotal_scanner import VirusTotalScanner
            import os
            vt = VirusTotalScanner(
                api_key=request.get("api_key") or os.environ.get("VT_API_KEY",""),
                db_path="./forensic_data/vt_cache.db",
            )
            return vt.run_full_scan(
                scan_processes=request.get("scan_processes", True),
                scan_forensic=request.get("scan_forensic", True),
                scan_downloads=request.get("scan_downloads", True),
            )
        except Exception as e:
            return _api_error(e)

    @app.post("/api/v1/vt/file", tags=["VirusTotal"])
    async def vt_check_file(request: dict = None):
        """파일 해시 VT 조회 (SHA256 or 파일 경로)"""
        request = request or {}
        try:
            from forensic.collectors.virustotal_scanner import VirusTotalScanner
            import os
            vt = VirusTotalScanner(
                api_key=request.get("api_key") or os.environ.get("VT_API_KEY",""))
            return vt.check_file_hash(
                file_path=request.get("file_path"),
                sha256=request.get("sha256"),
            ) or {"error": "결과 없음"}
        except Exception as e:
            return _api_error(e)

    @app.post("/api/v1/vt/url", tags=["VirusTotal"])
    async def vt_check_url(request: dict = None):
        """URL 악성 여부 VT 조회"""
        request = request or {}
        try:
            from forensic.collectors.virustotal_scanner import VirusTotalScanner
            import os
            vt = VirusTotalScanner(
                api_key=request.get("api_key") or os.environ.get("VT_API_KEY",""))
            return vt.check_url(request.get("url","")) or {"error": "결과 없음"}
        except Exception as e:
            return _api_error(e)

    @app.post("/api/v1/vt/ip", tags=["VirusTotal"])
    async def vt_check_ip(request: dict = None):
        """IP 주소 평판 VT 조회"""
        request = request or {}
        try:
            from forensic.collectors.virustotal_scanner import VirusTotalScanner
            import os
            vt = VirusTotalScanner(
                api_key=request.get("api_key") or os.environ.get("VT_API_KEY",""))
            return vt.check_ip(request.get("ip","")) or {"error": "결과 없음"}
        except Exception as e:
            return _api_error(e)

    @app.post("/api/v1/vt/processes", tags=["VirusTotal"])
    async def vt_scan_processes():
        """실행 중 프로세스 VT 해시 검사 (Process Explorer 방식)"""
        try:
            from forensic.collectors.virustotal_scanner import VirusTotalScanner
            import os
            vt = VirusTotalScanner(
                api_key=os.environ.get("VT_API_KEY",""),
                db_path="./forensic_data/vt_cache.db",
            )
            return {"processes": vt.scan_running_processes(max_procs=50),
                    "stats": vt.stats()}
        except Exception as e:
            return _api_error(e)

    @app.post("/api/v1/vt/upload", tags=["VirusTotal"])
    async def vt_upload_file(request: dict = None):
        """파일 VT 업로드 (DB에 없는 파일 분석 요청)"""
        request = request or {}
        try:
            from forensic.collectors.virustotal_scanner import VirusTotalScanner
            import os
            vt = VirusTotalScanner(
                api_key=request.get("api_key") or os.environ.get("VT_API_KEY",""))
            return vt.upload_file(request.get("file_path",""))
        except Exception as e:
            return _api_error(e)

    @app.get("/api/v1/vt/malicious", tags=["VirusTotal"])
    async def vt_malicious(min_detected: int = 1):
        """악성 탐지 파일 목록"""
        try:
            from forensic.collectors.virustotal_scanner import VirusTotalScanner
            vt = VirusTotalScanner(db_path="./forensic_data/vt_cache.db")
            return {"malicious": vt.get_malicious_files(min_detected),
                    "stats": vt.stats()}
        except Exception as e:
            return _api_error(e)

    @app.get("/api/v1/vt/stats", tags=["VirusTotal"])
    async def vt_stats():
        """VirusTotal 스캔 통계"""
        try:
            from forensic.collectors.virustotal_scanner import VirusTotalScanner
            vt = VirusTotalScanner(db_path="./forensic_data/vt_cache.db")
            return vt.stats()
        except Exception as e:
            return _api_error(e)

    @app.post("/api/v1/vt/domain", tags=["VirusTotal"])
    async def vt_check_domain(request: dict = None):
        """도메인 평판 VT 조회"""
        request = request or {}
        try:
            from forensic.collectors.virustotal_scanner import VirusTotalScanner
            import os
            vt = VirusTotalScanner(
                api_key=request.get("api_key") or os.environ.get("VT_API_KEY",""))
            return vt.check_domain(request.get("domain",""))
        except Exception as e:
            return _api_error(e)


    @app.get("/api/v1/vt/sarif", tags=["VirusTotal"])
    async def vt_sarif_export():
        """VT 스캔 결과 SARIF 2.1.0 내보내기"""
        try:
            from forensic.collectors.virustotal_scanner import VirusTotalScanner
            from reports.sarif import build_vt_sarif
            vt = VirusTotalScanner(db_path="./forensic_data/vt_cache.db")
            malicious = vt.get_malicious_files(min_detected=1)
            return build_vt_sarif(malicious)
        except Exception as e:
            return _api_error(e)

    @app.get("/api/v1/vt/process-explorer", tags=["VirusTotal"])
    async def vt_process_explorer():
        """Process Explorer 방식 실행 프로세스 VT 상태"""
        try:
            from forensic.collectors.virustotal_scanner import VirusTotalScanner
            import os
            vt = VirusTotalScanner(
                api_key=os.environ.get("VT_API_KEY",""),
                db_path="./forensic_data/vt_cache.db"
            )
            proc_results = vt.get_process_scan_results()
            stats        = vt.stats()
            return {
                "malicious_processes": proc_results,
                "stats":               stats,
                "api_configured":      stats.get("api_configured",False),
                "setup_guide": (
                    "export VT_API_KEY='your_key' 설정 후 "
                    "POST /api/v1/vt/processes 실행"
                ) if not stats.get("api_configured") else None,
            }
        except Exception as e:
            return _api_error(e)


    # ── v7.1 SysmonGuard (Sysinternals+) ────────────────────────────────────
    @app.post("/api/v1/sysmon/scan", tags=["SysmonGuard"])
    async def sysmon_full_scan(request: dict = None):
        """전체 시스템 분석 (Process Explorer+TCPView+Autoruns+Sigcheck+AccessChk)"""
        request = request or {}
        try:
            import os
            from forensic.collectors.sysmon_collector import SysmonCollector
            col = SysmonCollector(
                db_path="./forensic_data/sysmon.db",
                vt_api_key=os.environ.get("VT_API_KEY",""),
            )
            return col.run_full_analysis(
                check_vt         = request.get("check_vt", False),
                scan_processes   = request.get("scan_processes", True),
                scan_network     = request.get("scan_network", True),
                scan_autoruns    = request.get("scan_autoruns", True),
                scan_permissions = request.get("scan_permissions", True),
            )
        except Exception as e:
            return _api_error(e)

    @app.get("/api/v1/sysmon/processes", tags=["SysmonGuard"])
    async def sysmon_processes(check_vt: bool = False):
        """프로세스 트리 스냅샷 (Process Explorer 방식)"""
        try:
            import os
            from forensic.collectors.sysmon_collector import SysmonCollector
            col = SysmonCollector(vt_api_key=os.environ.get("VT_API_KEY",""))
            procs = col.snapshot_processes(check_vt=check_vt)
            suspicious = [p for p in procs if p.get("severity") in ("CRITICAL","HIGH")]
            return {"total": len(procs), "suspicious": len(suspicious),
                    "processes": procs, "critical_procs": suspicious}
        except Exception as e:
            return _api_error(e)

    @app.get("/api/v1/sysmon/network", tags=["SysmonGuard"])
    async def sysmon_network():
        """네트워크 연결 스냅샷 (TCPView 방식)"""
        try:
            from forensic.collectors.sysmon_collector import SysmonCollector
            col = SysmonCollector()
            nets = col.snapshot_network()
            suspicious = [n for n in nets if n.get("is_suspicious")]
            return {"total": len(nets), "suspicious": len(suspicious),
                    "connections": nets}
        except Exception as e:
            return _api_error(e)

    @app.get("/api/v1/sysmon/autoruns", tags=["SysmonGuard"])
    async def sysmon_autoruns():
        """자동 시작 항목 전체 스캔 (Autoruns 방식)"""
        try:
            from forensic.collectors.sysmon_collector import SysmonCollector
            col = SysmonCollector()
            runs = col.scan_autoruns()
            suspicious = [r for r in runs if r.get("severity") != "CLEAN"]
            return {"total": len(runs), "suspicious": len(suspicious),
                    "autoruns": runs}
        except Exception as e:
            return _api_error(e)

    @app.post("/api/v1/sysmon/sigcheck", tags=["SysmonGuard"])
    async def sysmon_sigcheck(request: dict = None):
        """파일 디지털 서명 검증 (Sigcheck 방식)"""
        request = request or {}
        try:
            from forensic.collectors.sysmon_collector import SysmonCollector
            col = SysmonCollector()
            paths = request.get("paths", [])
            return {"results": col.check_signatures(paths)}
        except Exception as e:
            return _api_error(e)

    @app.get("/api/v1/sysmon/permissions", tags=["SysmonGuard"])
    async def sysmon_permissions():
        """권한 이상 탐지 (AccessChk 방식) — SUID/SGID/world-write"""
        try:
            from forensic.collectors.sysmon_collector import SysmonCollector
            col = SysmonCollector()
            perms = col.audit_permissions()
            suspicious = [p for p in perms if p.get("severity") != "CLEAN"]
            return {"total": len(perms), "suspicious": len(suspicious),
                    "permissions": perms}
        except Exception as e:
            return _api_error(e)

    @app.get("/api/v1/sysmon/handles", tags=["SysmonGuard"])
    async def sysmon_handles(pid: int = None):
        """열린 파일 핸들 감사 (Handle/lsof 방식)"""
        try:
            from forensic.collectors.sysmon_collector import SysmonCollector
            col = SysmonCollector()
            handles = col.list_open_handles(pid=pid)
            suspicious = [h for h in handles if h.get("severity") != "CLEAN"]
            return {"total": len(handles), "suspicious": len(suspicious),
                    "handles": handles}
        except Exception as e:
            return _api_error(e)

    @app.get("/api/v1/sysmon/stats", tags=["SysmonGuard"])
    async def sysmon_stats():
        """SysmonGuard 분석 통계"""
        try:
            from forensic.collectors.sysmon_collector import (
                SysmonCollector, AUTORUN_LOCATIONS, SUSPICIOUS_PATTERNS
            )
            import platform
            col = SysmonCollector()
            plat = platform.system().lower()
            return {
                **col.stats(),
                "autorun_locations": len(AUTORUN_LOCATIONS.get(plat,[])),
                "suspicious_pattern_categories": len(SUSPICIOUS_PATTERNS),
            }
        except Exception as e:
            return _api_error(e)

    @app.get("/api/v1/sysmon/os-tools", tags=["SysmonGuard"])
    async def sysmon_os_tools():
        """OS별 도구 대응표 (Sysinternals 동등 도구)"""
        return {
            "sysinternals_reference": "https://learn.microsoft.com/en-us/sysinternals/downloads/",
            "tool_mapping": {
                "windows": {
                    "Process Explorer": {"equivalent":["psutil","WMI","wmic"],"description":"프로세스 트리·DLL·핸들"},
                    "Process Monitor":  {"equivalent":["ETW","pywin32"],"description":"파일·레지스트리·네트워크 이벤트"},
                    "TCPView":          {"equivalent":["netstat","WMI"],"description":"TCP/UDP 연결 실시간"},
                    "Autoruns":         {"equivalent":["Registry","schtasks","sc"],"description":"자동 시작 전체"},
                    "Sigcheck":         {"equivalent":["signtool","PowerShell"],"description":"서명·VT 통합"},
                    "AccessChk":        {"equivalent":["icacls","Get-Acl"],"description":"권한 감사"},
                    "Handle":           {"equivalent":["NtQuerySystemInformation"],"description":"파일 핸들"},
                },
                "linux": {
                    "Process Explorer": {"equivalent":["/proc","ps","htop"],"description":"프로세스 정보"},
                    "Process Monitor":  {"equivalent":["auditd","inotifywait","strace"],"description":"시스템 이벤트"},
                    "TCPView":          {"equivalent":["ss","lsof -i","netstat"],"description":"네트워크 연결"},
                    "Autoruns":         {"equivalent":["systemd","cron","/etc/init.d"],"description":"자동 시작"},
                    "Sigcheck":         {"equivalent":["sha256sum","objdump","strings"],"description":"파일 검증"},
                    "AccessChk":        {"equivalent":["find -perm","getfacl","ls -la"],"description":"권한 감사"},
                    "Handle":           {"equivalent":["lsof"],"description":"열린 파일"},
                    "Rootkit (extra)":  {"equivalent":["rkhunter","chkrootkit"],"description":"루트킷 탐지"},
                },
                "darwin": {
                    "Process Explorer": {"equivalent":["ps","Activity Monitor","sysctl"],"description":"프로세스 정보"},
                    "Process Monitor":  {"equivalent":["dtrace","fs_usage","opensnoop"],"description":"파일 활동"},
                    "TCPView":          {"equivalent":["lsof -i","netstat","Little Snitch"],"description":"네트워크"},
                    "Autoruns":         {"equivalent":["launchd","launchctl","plist"],"description":"자동 시작"},
                    "Sigcheck":         {"equivalent":["codesign","spctl","xcrun"],"description":"앱 서명"},
                    "AccessChk":        {"equivalent":["ls -la","GetFileInfo"],"description":"권한 감사"},
                    "Handle":           {"equivalent":["lsof"],"description":"열린 파일"},
                    "Extra":            {"equivalent":["kextstat","KnockKnock"],"description":"커널 확장·루트킷"},
                },
                "cross_platform": {
                    "osquery":      {"description":"SQL로 OS 정보 쿼리 (Win/Linux/Mac)"},
                    "Velociraptor": {"description":"DFIR 에이전트 (Win/Linux/Mac)"},
                    "Falco":        {"description":"eBPF 런타임 보안 (Linux/Mac)"},
                },
            }
        }


    @app.post("/api/v1/sysmon/memory", tags=["SysmonGuard"])
    async def sysmon_memory(request: dict = None):
        """메모리 분석 (RAMMap/VMMap 방식) — RWX·코드인젝션·힙스프레이 탐지"""
        request = request or {}
        try:
            from forensic.collectors.memory_analyzer import MemoryAnalyzer
            ma = MemoryAnalyzer()
            if request.get("pid"):
                return ma.analyze_process_memory(int(request["pid"]))
            return ma.scan_all_processes(max_procs=request.get("max_procs",10))
        except Exception as e:
            return _api_error(e)

    @app.get("/api/v1/sysmon/memory/overview", tags=["SysmonGuard"])
    async def sysmon_memory_overview():
        """시스템 메모리 개요 (RAMMap 방식)"""
        try:
            from forensic.collectors.memory_analyzer import MemoryAnalyzer
            ma = MemoryAnalyzer()
            return ma.get_memory_overview()
        except Exception as e:
            return _api_error(e)

    @app.post("/api/v1/sysmon/rootkit", tags=["SysmonGuard"])
    async def sysmon_rootkit_scan():
        """루트킷 스캔 (rkhunter/chkrootkit/KnockKnock 방식)"""
        try:
            from forensic.collectors.rootkit_detector import RootkitDetector
            rd = RootkitDetector()
            return rd.scan()
        except Exception as e:
            return _api_error(e)

    @app.get("/api/v1/sysmon/files/audit", tags=["SysmonGuard"])
    async def sysmon_file_audit():
        """파일 감시 스냅샷 (Process Monitor 방식)"""
        try:
            from forensic.collectors.file_watcher import FileWatcher, WATCH_TARGETS
            import platform
            fw = FileWatcher()
            result = fw.audit_snapshot()
            result["watch_targets"] = WATCH_TARGETS.get(
                platform.system().lower(), [])
            return result
        except Exception as e:
            return _api_error(e)

    @app.get("/api/v1/sysmon/files/events", tags=["SysmonGuard"])
    async def sysmon_file_events(hours: int = 1, severity: str = None):
        """최근 파일 이벤트 (실시간 감시 결과)"""
        try:
            from forensic.collectors.file_watcher import FileWatcher
            fw = FileWatcher()
            return {
                "events": fw.get_recent_events(hours, severity),
                "stats":  fw.stats(),
            }
        except Exception as e:
            return _api_error(e)


    # ── v7.1 SIGMA + Sysmon + osquery ───────────────────────────────────────
    @app.post("/api/v1/sigma/run", tags=["SIGMA"])
    async def sigma_run_all(request: dict = None):
        """SIGMA 규칙 기반 이벤트 상관관계 분석"""
        request = request or {}
        try:
            from forensic.analyzers.sigma_engine import SigmaEngine
            eng = SigmaEngine(base_dir="./forensic_data")
            return eng.run_all_rules(hours=request.get("hours",24),
                                      min_severity=request.get("min_severity","medium"))
        except Exception as e:
            return _api_error(e)

    @app.get("/api/v1/sigma/rules", tags=["SIGMA"])
    async def sigma_list_rules():
        """SIGMA 규칙 목록 (내장 + 사용자 정의)"""
        try:
            from forensic.analyzers.sigma_engine import SigmaEngine, BUILTIN_SIGMA_RULES
            return {
                "total":        len(BUILTIN_SIGMA_RULES),
                "rules":        [{"id":r["id"],"title":r["title"],
                                  "tactic":r.get("tactic",""),
                                  "severity":r.get("severity",""),
                                  "tags":r.get("tags",[])}
                                 for r in BUILTIN_SIGMA_RULES],
                "kr_rules":     sum(1 for r in BUILTIN_SIGMA_RULES
                                    if any("korea" in t for t in r.get("tags",[]))),
                "sigma_ref":    "https://github.com/SigmaHQ/sigma",
            }
        except Exception as e:
            return _api_error(e)

    @app.post("/api/v1/sigma/rules/custom", tags=["SIGMA"])
    async def sigma_add_custom(request: dict = None):
        """사용자 정의 SIGMA 규칙 등록"""
        if not request:
            return {"error": "규칙 데이터 필요"}
        try:
            from forensic.analyzers.sigma_engine import SigmaEngine
            eng = SigmaEngine(base_dir="./forensic_data")
            return eng.add_custom_rule(request)
        except Exception as e:
            return _api_error(e)

    @app.get("/api/v1/sigma/hits", tags=["SIGMA"])
    async def sigma_recent_hits(hours: int = 24, severity: str = None):
        """최근 SIGMA 탐지 결과"""
        try:
            from forensic.analyzers.sigma_engine import SigmaEngine
            eng = SigmaEngine(base_dir="./forensic_data")
            return {
                "hits":  eng.get_recent_hits(hours, severity),
                "stats": eng.stats(),
            }
        except Exception as e:
            return _api_error(e)

    @app.post("/api/v1/sysmon/parse", tags=["Sysmon"])
    async def sysmon_parse_xml(request: dict = None):
        """Sysmon XML/EVTX 이벤트 파싱"""
        request = request or {}
        try:
            from forensic.parsers.sysmon_xml_parser import SysmonXmlParser
            parser = SysmonXmlParser()
            xml_path = request.get("xml_path")
            if xml_path:
                return parser.parse_file(xml_path)
            return parser.collect_live()
        except Exception as e:
            return _api_error(e)

    @app.get("/api/v1/sysmon/events", tags=["Sysmon"])
    async def sysmon_get_events(hours: int = 24, event_id: int = None):
        """Sysmon 이벤트 조회"""
        try:
            from forensic.parsers.sysmon_xml_parser import SysmonXmlParser, SYSMON_EVENT_MAP
            parser = SysmonXmlParser()
            if event_id:
                return {"events": parser.get_by_event_id(event_id),
                        "event_info": SYSMON_EVENT_MAP.get(event_id,{})}
            return {"critical": parser.get_critical_events(hours),
                    "stats": parser.stats(),
                    "event_map": SYSMON_EVENT_MAP}
        except Exception as e:
            return _api_error(e)

    @app.get("/api/v1/osquery/run", tags=["osquery"])
    async def osquery_run_security():
        """osquery 보안 쿼리 실행 (설치 필요)"""
        try:
            from forensic.collectors.osquery_adapter import OsqueryAdapter, SECURITY_QUERIES
            adapter = OsqueryAdapter()
            if not adapter.is_available():
                return {
                    "available": False,
                    "install":   "https://osquery.io/downloads/",
                    "alternative": "NextSAST SysmonCollector로 대체 가능",
                    "queries":   [{k:{"desc":v["desc"],"severity":v["sev"]}}
                                  for k,v in SECURITY_QUERIES.items()],
                }
            return adapter.run_security_queries()
        except Exception as e:
            return _api_error(e)

    @app.get("/api/v1/osquery/queries", tags=["osquery"])
    async def osquery_list_queries():
        """osquery 보안 쿼리 목록"""
        try:
            from forensic.collectors.osquery_adapter import SECURITY_QUERIES
            return {
                "total": len(SECURITY_QUERIES),
                "queries": [{
                    "name": k, "desc": v["desc"],
                    "severity": v.get("sev","INFO"),
                    "sql": v["sql"],
                } for k,v in SECURITY_QUERIES.items()],
                "osquery_docs": "https://osquery.io/schema/",
            }
        except Exception as e:
            return _api_error(e)


    # ── 통합 SARIF 리포터 ────────────────────────────────────────────────────
    @app.post("/api/v1/sarif/unified", tags=["Reports"])
    async def sarif_unified_export(request: dict = None):
        """모든 수집기 결과를 단일 SARIF 2.1.0으로 내보내기"""
        request = request or {}
        try:
            from reports.unified_sarif import build_unified_sarif
            sarif = build_unified_sarif(
                code_findings     = request.get("code_findings"),
                forensic_findings = request.get("forensic_findings"),
                vt_findings       = request.get("vt_findings"),
                sysmon_findings   = request.get("sysmon_findings"),
                sigma_findings    = request.get("sigma_findings"),
                meta              = request.get("meta",{}),
            )
            return sarif
        except Exception as e:
            return _api_error(e)

    @app.get("/api/v1/sarif/schema", tags=["Reports"])
    async def sarif_schema_info():
        """SARIF 스키마 정보 및 통합 가이드"""
        return {
            "schema":    "SARIF 2.1.0",
            "supported_sources": [
                "SAST 코드 스캔 (Ultra Rules 135개)",
                "포렌식 수집 (솔루션 59개)",
                "VirusTotal (20개 신뢰 엔진)",
                "SysmonGuard (26개 이벤트 ID)",
                "SIGMA 이벤트 상관관계 (30개 규칙)",
            ],
            "consumers": [
                "GitHub Code Scanning",
                "Azure DevOps",
                "VS Code SARIF Viewer",
                "SonarQube",
            ],
            "endpoint": "POST /api/v1/sarif/unified",
        }


    # ── 에이전트 오케스트레이터 ──────────────────────────────────────────────
    @app.get("/api/v1/agents/status", tags=["Agents"])
    async def agents_status():
        """18개 에이전트 전체 상태 조회"""
        try:
            from agents.orchestrator import AgentOrchestrator, AGENT_CATALOG, EXIT_CODES
            orch = AgentOrchestrator()
            return orch.status()
        except Exception as e:
            return _api_error(e)

    @app.post("/api/v1/agents/run", tags=["Agents"])
    async def agents_run_all(request: dict = None):
        """전체 에이전트 통합 실행"""
        request = request or {}
        try:
            from agents.orchestrator import AgentOrchestrator
            orch = AgentOrchestrator(
                max_workers=request.get("max_workers",4),
                timeout_sec=request.get("timeout_sec",120),
            )
            return orch.run_all(
                findings     = request.get("findings",[]),
                scan_path    = request.get("scan_path","."),
                run_forensic = request.get("run_forensic",True),
                run_sysmon   = request.get("run_sysmon",False),
                run_vt       = request.get("run_vt",False),
                agent_ids    = request.get("agent_ids"),
                parallel     = request.get("parallel",True),
            )
        except Exception as e:
            return _api_error(e)

    @app.get("/api/v1/agents/catalog", tags=["Agents"])
    async def agents_catalog():
        """에이전트 카탈로그 (18개 에이전트 목록)"""
        try:
            from agents.orchestrator import AGENT_CATALOG, EXIT_CODES
            return {
                "total":      len(AGENT_CATALOG),
                "agents":     [{"id":k,"name":v["name"],
                                "group":v["group"],"critical":v["critical"]}
                                for k,v in AGENT_CATALOG.items()],
                "exit_codes": EXIT_CODES,
                "groups":     list(set(v["group"] for v in AGENT_CATALOG.values())),
            }
        except Exception as e:
            return _api_error(e)


    @app.post("/api/v1/forensic/legal-evidence", tags=["Forensic"])
    async def forensic_legal_evidence(request: dict = None):
        """포렌식 법적 증거 보고서 생성 (Chain of Custody)"""
        request = request or {}
        try:
            from forensic.reporters.legal_evidence_reporter import LegalEvidenceReporter
            reporter = LegalEvidenceReporter(base_dir="./forensic_data")
            out = reporter.generate(
                findings      = request.get("findings",[]),
                vt_result     = request.get("vt_result"),
                sysmon_result = request.get("sysmon_result"),
                sigma_result  = request.get("sigma_result"),
            )
            return {"report_path": out, "generated": True}
        except Exception as e:
            return _api_error(e)

    @app.post("/api/v1/remediation/incident-plan", tags=["Remediation"])
    async def remediation_incident_plan(request: dict = None):
        """통합 사고 대응 계획 생성 (VT+Sysmon+SIGMA)"""
        request = request or {}
        try:
            from scanner.remediation_advisor import RemediationAdvisor
            advisor = RemediationAdvisor()
            return advisor.build_incident_response_plan(
                vt_result     = request.get("vt_result"),
                sysmon_result = request.get("sysmon_result"),
                sigma_result  = request.get("sigma_result"),
            )
        except Exception as e:
            return _api_error(e)

    @app.get("/api/v1/remediation/threat-advice/{threat_type}", tags=["Remediation"])
    async def remediation_threat_advice(threat_type: str):
        """위협 유형별 대응 가이드 (VT·Sysmon·SIGMA)"""
        try:
            from scanner.remediation_advisor import RemediationAdvisor
            advisor = RemediationAdvisor()
            return advisor.get_threat_advice(threat_type)
        except Exception as e:
            return _api_error(e)


    # ── WebSocket 실시간 이벤트 스트리밍 ────────────────────────────────────
    from fastapi import WebSocket, WebSocketDisconnect
    from fastapi.responses import HTMLResponse
    import asyncio, json as _json

    class _ConnectionManager:
        def __init__(self):
            self.active: list = []
        async def connect(self, ws: WebSocket):
            if not _ws_origin_ok(ws):
                await ws.close(code=1008)      # 정책 위반 — 교차 출처 핸드셰이크 거부
                raise RuntimeError("websocket origin 거부")
            await ws.accept()
            self.active.append(ws)
        def disconnect(self, ws: WebSocket):
            if ws in self.active:
                self.active.remove(ws)
        async def broadcast(self, msg: dict):
            dead = []
            for ws in self.active:
                try:
                    await ws.send_text(_json.dumps(msg, ensure_ascii=False))
                except Exception:
                    dead.append(ws)
            for ws in dead:
                self.disconnect(ws)

    _ws_manager = _ConnectionManager()

    @app.websocket("/ws/events")
    async def ws_events(websocket: WebSocket):
        """실시간 포렌식·Sysmon·VT·SIGMA 이벤트 스트리밍"""
        if not _ws_origin_ok(websocket):
            await websocket.close(code=1008)   # 교차 출처 핸드셰이크 거부(CWE-1385)
            return
        await _ws_manager.connect(websocket)
        try:
            while True:
                # 클라이언트 ping 수신
                try:
                    data = await asyncio.wait_for(
                        websocket.receive_text(), timeout=30)
                    if data == "ping":
                        await websocket.send_text(_json.dumps({"type":"pong"}))
                except asyncio.TimeoutError:
                    # 30초마다 하트비트 전송
                    import platform, time
                    await websocket.send_text(_json.dumps({
                        "type":      "heartbeat",
                        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                        "platform":  platform.system(),
                        "connected": len(_ws_manager.active),
                    }))
        except WebSocketDisconnect:
            _ws_manager.disconnect(websocket)

    @app.post("/ws/broadcast")
    async def ws_broadcast(event: dict):
        """이벤트를 모든 WebSocket 클라이언트에 브로드캐스트"""
        await _ws_manager.broadcast(event)
        return {"broadcast": True, "clients": len(_ws_manager.active)}

    @app.get("/ws/clients")
    async def ws_clients():
        """연결된 WebSocket 클라이언트 수"""
        return {"connected": len(_ws_manager.active)}

    @app.get("/ws/demo",  tags=["Dashboard"])
    async def ws_demo():
        """WebSocket 실시간 대시보드 데모"""
        return """<!DOCTYPE html>
<html><head><meta charset="UTF-8"><title>NextSAST 실시간 이벤트</title>
<style>
body{background:#05080f;color:#e2e8f0;font-family:monospace;padding:20px}
#log{background:#0d1220;border:1px solid #1e2d45;border-radius:8px;padding:12px;
     height:400px;overflow-y:auto;font-size:12px}
.CRITICAL{color:#ff3b5c}.HIGH{color:#ff6b35}.MEDIUM{color:#ffd700}
.heartbeat{color:#64748b}.pong{color:#00ff88}
.status{padding:6px 12px;border-radius:4px;display:inline-block;margin-bottom:12px}
</style></head>
<body>
<h2 style="color:#00d4ff">NextSAST v7.1 — 실시간 이벤트 스트림</h2>
<div id="status" class="status" style="background:rgba(255,59,92,.1);color:#ff3b5c">● 연결 중...</div>
<div id="log"></div>
<script>
const log = document.getElementById('log');
const status = document.getElementById('status');
const wsProto = location.protocol === 'https:' ? 'wss:' : 'ws:';
const ws = new WebSocket(`${wsProto}//${location.host}/ws/events`);
ws.onopen = () => {
  status.textContent = '● 연결됨';
  status.style.background = 'rgba(0,255,136,.1)';
  status.style.color = '#00ff88';
  setInterval(() => ws.send('ping'), 25000);
};
ws.onmessage = (e) => {
  const d = JSON.parse(e.data);
  const div = document.createElement('div');
  const t = new Date().toLocaleTimeString('ko-KR');
  const sev = d.severity || d.type || 'INFO';
  div.className = sev;
  div.textContent = `[${t}] [${sev}] ${d.message || d.type || JSON.stringify(d)}`;
  log.insertBefore(div, log.firstChild);
  if (log.children.length > 200) log.removeChild(log.lastChild);
};
ws.onclose = () => {
  status.textContent = '● 연결 끊김';
  status.style.background = 'rgba(255,59,92,.1)';
  status.style.color = '#ff3b5c';
};
</script>
</body></html>"""


    # ── 패치 스니펫 생성기 ──────────────────────────────────────────────────
    @app.post("/api/v1/patch/snippets", tags=["Remediation"])
    async def patch_snippets(request: dict = None):
        """취약점 발견 목록 → 언어별 안전 코드 스니펫 자동 생성"""
        request = request or {}
        try:
            from scanner.patch_snippet_generator import PatchSnippetGenerator
            gen = PatchSnippetGenerator()
            return {
                "snippets": gen.get_for_findings(request.get("findings",[])),
                "pr_body":  gen.generate_pr_body(request.get("findings",[])),
                "stats":    gen.stats(),
            }
        except Exception as e:
            return _api_error(e)

    @app.get("/api/v1/patch/rules", tags=["Remediation"])
    async def patch_rules():
        """패치 스니펫 지원 규칙 목록"""
        try:
            from scanner.patch_snippet_generator import PatchSnippetGenerator, PATCH_DB
            gen = PatchSnippetGenerator()
            return {
                "stats": gen.stats(),
                "snippets": [{
                    "rule_id": k,
                    "title":   v.get("title",""),
                    "lang":    v.get("lang",""),
                } for k,v in PATCH_DB.items()],
            }
        except Exception as e:
            return _api_error(e)

    @app.post("/api/v1/tickets/vt", tags=["Tickets"])
    async def ticket_vt(request: dict = None):
        """VT 악성 탐지 → 자동 JIRA/GitHub 티켓"""
        request = request or {}
        try:
            from forensic.reporters.ticket_creator import TicketCreator
            tc = TicketCreator()
            return tc.create_vt_ticket(
                request.get("vt_result",{}),
                project=request.get("project"),
            )
        except Exception as e:
            return _api_error(e)

    @app.post("/api/v1/tickets/sigma", tags=["Tickets"])
    async def ticket_sigma(request: dict = None):
        """SIGMA 공격 체인 → 자동 JIRA/GitHub 티켓"""
        request = request or {}
        try:
            from forensic.reporters.ticket_creator import TicketCreator
            tc = TicketCreator()
            return tc.create_sigma_ticket(
                request.get("sigma_result",{}),
                project=request.get("project"),
            )
        except Exception as e:
            return _api_error(e)


    # ── ISMS-P 2023 통제 매핑 ────────────────────────────────────────────────
    @app.post("/api/v1/isms/map", tags=["Compliance"])
    async def isms_map_findings(request: dict = None):
        """발견 목록 → ISMS-P 2023 통제 항목 매핑 (102개 기준)"""
        request = request or {}
        try:
            from compliance.isms_mapper import map_findings_to_isms
            return map_findings_to_isms(request.get("findings",[]))
        except Exception as e:
            return _api_error(e)

    @app.get("/api/v1/isms/controls", tags=["Compliance"])
    async def isms_list_controls(category: str = None):
        """ISMS-P 2023 전체 통제 기준 목록 (102개)"""
        try:
            from compliance.isms_mapper import ISMS_P_2023_CONTROLS
            controls = ISMS_P_2023_CONTROLS
            if category:
                controls = {k:v for k,v in controls.items()
                            if v.get("category","") == category}
            by_category = {}
            for k,v in ISMS_P_2023_CONTROLS.items():
                cat = v.get("category","")
                by_category[cat] = by_category.get(cat,0) + 1
            return {
                "total":      len(ISMS_P_2023_CONTROLS),
                "by_category":by_category,
                "controls":   {k:v for k,v in list(controls.items())[:50]},
            }
        except Exception as e:
            return _api_error(e)

    @app.get("/api/v1/benchmark/health", tags=["System"])
    async def system_benchmark():
        """시스템 성능 지표 (모듈 로드 시간)"""
        import time
        metrics = {}
        mods = [
            ("rules.world_class",          "ALL_ULTRA_RULES"),
            ("forensic.analyzers.sigma_engine","BUILTIN_SIGMA_RULES"),
            ("agents.orchestrator",        "AGENT_CATALOG"),
        ]
        for mod, attr in mods:
            t = time.perf_counter()
            try:
                m = __import__(mod, fromlist=[attr])
                val = getattr(m, attr, None)
                elapsed_ms = (time.perf_counter()-t)*1000
                metrics[mod] = {
                    "load_ms": round(elapsed_ms,1),
                    "count":   len(val) if val else 0,
                }
            except Exception as e:
                metrics[mod] = _api_error(e)
        return {"metrics": metrics, "platform": __import__("platform").system()}


    # ── KR APT 위협 인텔리전스 ───────────────────────────────────────────────
    @app.get("/api/v1/apt/profiles", tags=["APT Intel"])
    async def apt_profiles():
        """한국 관련 APT 그룹 프로파일 (Kimsuky·Lazarus·Andariel·APT37·APT10)"""
        try:
            from scanner.kr_apt_intel import APT_PROFILES, KR_APT_TECHNIQUES, IOC_PATTERNS
            return {
                "total_groups":    len(APT_PROFILES),
                "total_techniques":len(KR_APT_TECHNIQUES),
                "profiles": {
                    k: {
                        "aliases":    v["aliases"],
                        "nation":     v["nation"],
                        "mitre_id":   v["mitre_id"],
                        "target":     v["target"],
                        "tools":      v["tools"],
                        "techniques": v["techniques"],
                    }
                    for k,v in APT_PROFILES.items()
                },
                "ioc_pattern_counts": {
                    g: sum(len(p) for p in iocs.values() if isinstance(p,list))
                    for g, iocs in IOC_PATTERNS.items()
                },
            }
        except Exception as e:
            return _api_error(e)

    @app.post("/api/v1/apt/scan", tags=["APT Intel"])
    async def apt_scan_iocs(request: dict = None):
        """텍스트·로그에서 KR APT IoC 탐지"""
        request = request or {}
        try:
            from scanner.kr_apt_intel import KRAPTIntelligence
            intel = KRAPTIntelligence()
            hits  = intel.scan_for_iocs(
                request.get("text",""),
                source=request.get("source","api")
            )
            return {"hits": hits, "count": len(hits), "stats": intel.stats()}
        except Exception as e:
            return _api_error(e)

    @app.get("/api/v1/apt/techniques/{group}", tags=["APT Intel"])
    async def apt_techniques(group: str):
        """특정 APT 그룹의 MITRE ATT&CK 기법"""
        try:
            from scanner.kr_apt_intel import KRAPTIntelligence
            intel = KRAPTIntelligence()
            return {
                "group":      group,
                "profile":    intel.get_apt_profile(group),
                "techniques": intel.get_techniques_for_group(group),
            }
        except Exception as e:
            return _api_error(e)

    @app.post("/api/v1/system/migrate", tags=["System"])
    async def system_migrate(request: dict = None):
        """DB 스키마 v7.1 마이그레이션"""
        request = request or {}
        try:
            from pathlib import Path
            base = request.get("base_dir","./forensic_data")
            import scripts.migrate_db as m
            import io, contextlib
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                m.run_migration(base)
            return {"output": buf.getvalue(), "status":"ok"}
        except Exception as e:
            return _api_error(e)


    # ── VEX CycloneDX ──────────────────────────────────────────────────────────
    @app.post("/api/v1/vex/generate", tags=["Reports"])
    async def vex_generate(request: dict = None):
        """스캔 결과 → VEX (Vulnerability Exploitability eXchange) 문서"""
        request = request or {}
        try:
            from reports.vex_generator import vex_from_scan_results
            return vex_from_scan_results(
                findings     = request.get("findings",[]),
                product_name = request.get("product_name","Unknown"),
                product_ver  = request.get("product_version","1.0.0"),
            )
        except Exception as e:
            return _api_error(e)

    @app.get("/api/v1/hunt/kr-apt", tags=["Threat Hunt"])
    async def hunt_kr_apt():
        """KR APT 특화 위협 헌팅 쿼리 목록"""
        try:
            from scanner.threat_hunt_library import BUILTIN_HUNT_QUERIES
            kr_queries = [q for q in BUILTIN_HUNT_QUERIES
                          if q.get("group") == "kr_apt"]
            return {
                "total": len(kr_queries),
                "queries": kr_queries,
                "groups": ["kimsuky","lazarus","apt37","andariel","apt10"],
            }
        except Exception as e:
            return _api_error(e)

    @app.get("/api/v1/hunt/stats", tags=["Threat Hunt"])
    async def hunt_stats():
        """위협 헌팅 쿼리 통계"""
        try:
            from scanner.threat_hunt_library import BUILTIN_HUNT_QUERIES
            from collections import Counter
            groups = Counter(q.get("group","") for q in BUILTIN_HUNT_QUERIES)
            sev    = Counter(q.get("severity","") for q in BUILTIN_HUNT_QUERIES)
            return {
                "total":    len(BUILTIN_HUNT_QUERIES),
                "by_group": dict(groups),
                "by_severity": dict(sev),
            }
        except Exception as e:
            return _api_error(e)


    # ══ OmniCVE Fusion Engine ═════════════════════════════════════════════════
    @app.post("/api/v1/omnicve/search", tags=["OmniCVE"])
    async def omnicve_search(request: dict = None):
        """고속 CVE 검색 (FastCVE 방식 로컬 SQLite)"""
        request = request or {}
        try:
            from cve_pipeline.omnicve_fusion import OmniCVEFusion
            fusion = OmniCVEFusion()
            return {
                "results": fusion.search_local(
                    request.get("query",""),
                    limit=request.get("limit",20),
                    min_cvss=request.get("min_cvss",0),
                    in_kev_only=request.get("kev_only",False),
                ),
                "stats": fusion.stats(),
            }
        except Exception as e:
            return _api_error(e)

    @app.get("/api/v1/omnicve/cve/{cve_id}", tags=["OmniCVE"])
    async def omnicve_get_cve(cve_id: str):
        """단일 CVE 조회 (캐시→NVD 폴백)"""
        try:
            from cve_pipeline.omnicve_fusion import OmniCVEFusion
            fusion = OmniCVEFusion()
            result = fusion.get_cve(cve_id)
            if not result:
                return {"error": f"{cve_id} 없음"}
            return result
        except Exception as e:
            return _api_error(e)

    @app.get("/api/v1/omnicve/cwe/top25", tags=["OmniCVE"])
    async def omnicve_cwe_top25():
        """CWE Top 25 2023 목록"""
        try:
            from cve_pipeline.omnicve_fusion import CWE_TOP25_2023, CWE_CAPEC_ATTACK_MAP
            items = []
            for rank, entry in enumerate(CWE_TOP25_2023, 1):
                cwe_id, name, score = entry[0], entry[1], entry[2]
                info = CWE_CAPEC_ATTACK_MAP.get(cwe_id, {})
                items.append({
                    "rank":    rank,
                    "cwe_id":  cwe_id,
                    "name":    name,
                    "score":   score,
                    "owasp":   info.get("owasp", ""),
                    "capec":   info.get("capec", []),
                    "attack":  info.get("attack", []),
                    "kr_desc": info.get("kr_description", ""),
                })
            return {
                "year":   2023,
                "source": "https://cwe.mitre.org/top25/",
                "total":  len(items),
                "top25":  items,
            }
        except Exception as e:
            import traceback
            return _api_error(e)


    @app.get("/api/v1/omnicve/cwe/{cwe_id}", tags=["OmniCVE"])
    async def omnicve_get_cwe(cwe_id: str):
        """CWE 정보 + CAPEC + ATT&CK 3중 매핑"""
        try:
            from cve_pipeline.omnicve_fusion import OmniCVEFusion, CWE_CAPEC_ATTACK_MAP
            fusion = OmniCVEFusion()
            return fusion.get_cwe_info(cwe_id) or {"error": f"{cwe_id} 없음"}
        except Exception as e:
            return _api_error(e)

    @app.get("/api/v1/omnicve/owasp/top10", tags=["OmniCVE"])
    async def omnicve_owasp_top10():
        """OWASP Top 10 2021 매핑"""
        try:
            from cve_pipeline.omnicve_fusion import OWASP_TOP10_2021
            return {
                "year":   2021,
                "source": "https://owasp.org/Top10/",
                "total":  len(OWASP_TOP10_2021),
                "items":  [{"id":k,**v} for k,v in OWASP_TOP10_2021.items()],
            }
        except Exception as e:
            return _api_error(e)

    @app.post("/api/v1/omnicve/kev/fetch", tags=["OmniCVE"])
    async def omnicve_fetch_kev():
        """CISA KEV 최신 목록 수집"""
        try:
            from cve_pipeline.omnicve_fusion import OmniCVEFusion
            fusion  = OmniCVEFusion()
            results = fusion.fetch_kev()
            return {"fetched": len(results), "source": "CISA KEV"}
        except Exception as e:
            return _api_error(e)

    @app.post("/api/v1/omnicve/knvd/fetch", tags=["OmniCVE"])
    async def omnicve_fetch_knvd():
        """KISA KNVD 한국 취약점 수집"""
        try:
            from cve_pipeline.omnicve_fusion import OmniCVEFusion
            fusion  = OmniCVEFusion()
            results = fusion.fetch_knvd_recent()
            return {"fetched": len(results), "source": "KISA KNVD"}
        except Exception as e:
            return _api_error(e)

    @app.post("/api/v1/omnicve/qrs/calculate", tags=["OmniCVE"])
    async def omnicve_qrs_calculate(request: dict = None):
        """7차원 Quantum Risk Score 계산"""
        request = request or {}
        try:
            from cve_pipeline.omnicve_fusion import QuantumRiskScorer
            return QuantumRiskScorer.calc(
                cvss=request.get("cvss",0.0),
                epss=request.get("epss",0.0),
                in_kev=request.get("in_kev",False),
                published=request.get("published",""),
                attack_complexity=request.get("attack_complexity","LOW"),
                kr_relevance=request.get("kr_relevance",1.0),
                sightings=request.get("sightings",0),
            )
        except Exception as e:
            return _api_error(e)

    @app.post("/api/v1/omnicve/enrich", tags=["OmniCVE"])
    async def omnicve_enrich_findings(request: dict = None):
        """발견 목록 → OmniCVE 데이터 풍부화 (CWE+CAPEC+ATT&CK+QRS)"""
        request = request or {}
        try:
            from cve_pipeline.omnicve_fusion import OmniCVEFusion
            fusion   = OmniCVEFusion()
            enriched = [fusion.enrich_finding(f)
                        for f in request.get("findings",[])]
            return {
                "count":    len(enriched),
                "findings": enriched,
                "summary": {
                    "with_cwe":    sum(1 for f in enriched if f.get("cwe")),
                    "in_kev":      sum(1 for f in enriched if f.get("in_kev")),
                    "with_patch":  sum(1 for f in enriched if f.get("patch_guide")),
                    "avg_qrs":     round(sum(f.get("qrs",0) for f in enriched)/len(enriched),2)
                                   if enriched else 0,
                },
            }
        except Exception as e:
            return _api_error(e)

    @app.get("/api/v1/omnicve/stats", tags=["OmniCVE"])
    async def omnicve_stats():
        """OmniCVE 엔진 통계"""
        try:
            from cve_pipeline.omnicve_fusion import (
                OmniCVEFusion, SOURCES, CWE_CAPEC_ATTACK_MAP,
                OWASP_TOP10_2021, CWE_TOP25_2023
            )
            fusion = OmniCVEFusion()
            return {
                **fusion.stats(),
                "sources_detail": {
                    k:{"name":v["name"],"docs":v["docs"],"kr_relevance":v["kr_relevance"]}
                    for k,v in SOURCES.items()
                },
            }
        except Exception as e:
            return _api_error(e)

    # ── Snyk-style 보고서 ────────────────────────────────────────────────────
    @app.post("/api/v1/reports/snyk", tags=["Reports"])
    async def report_snyk_style(request: dict = None):
        """Snyk-style 개발자 첫 보고서 생성"""
        request = request or {}
        try:
            from reports.snyk_style_reporter import generate_snyk_report
            from cve_pipeline.omnicve_fusion import OmniCVEFusion
            fusion = OmniCVEFusion()
            html   = generate_snyk_report(
                findings   = request.get("findings",[]),
                scan_path  = request.get("scan_path","."),
                omnicve    = fusion,
                output_path= request.get("output_path"),
            )
            return {"html_size": len(html), "generated": True,
                    "preview": html[:500]}
        except Exception as e:
            return _api_error(e)


    # ── OSV.dev + CVEDetails + AssetRisk + AI Guardian ──────────────────────
    @app.post("/api/v1/osv/scan", tags=["OmniCVE"])
    async def osv_scan_package(request: dict = None):
        """OSV.dev 패키지 취약점 조회 (PyPI·npm·Go·Maven 등)"""
        request = request or {}
        try:
            from cve_pipeline.osv_adapter import OSVAdapter
            adapter = OSVAdapter()
            if request.get("file"):
                return {"results": adapter.scan_file(request["file"]),
                        "source": "osv.dev"}
            pkg = request.get("package","")
            eco = request.get("ecosystem","PyPI")
            ver = request.get("version","")
            return {
                "results": adapter.query_package(pkg, eco, ver),
                "source":  "osv.dev",
                "url":     f"https://osv.dev/",
            }
        except Exception as e:
            return _api_error(e)

    @app.get("/api/v1/cvedetails/products", tags=["OmniCVE"])
    async def cvedetails_products():
        """CVEDetails 지원 제품 목록"""
        try:
            from cve_pipeline.cvedetails_adapter import MAJOR_PRODUCTS
            return {
                "total":       len(MAJOR_PRODUCTS),
                "kr_products": [k for k,v in MAJOR_PRODUCTS.items() if v["kr"]>=2.0],
                "products":    {k:{"kr_relevance":v["kr"]} for k,v in MAJOR_PRODUCTS.items()},
            }
        except Exception as e:
            return _api_error(e)

    @app.post("/api/v1/cvedetails/fetch/{product}", tags=["OmniCVE"])
    async def cvedetails_fetch(product: str):
        """제품별 최신 CVE 수집"""
        try:
            from cve_pipeline.cvedetails_adapter import CVEDetailsAdapter, MAJOR_PRODUCTS
            if product not in MAJOR_PRODUCTS:
                return {"error": f"지원 제품 없음: {product}"}
            adapter = CVEDetailsAdapter()
            return {"product": product, "results": adapter.fetch_product(product)}
        except Exception as e:
            return _api_error(e)

    @app.post("/api/v1/ai/explain", tags=["AI Guardian"])
    async def ai_explain_vulnerability(request: dict = None):
        """AI Guardian — 취약점 자연어 설명 (Claude API)"""
        request = request or {}
        try:
            from agent_ext.agent19_ai_guardian import Agent19AIGuardian
            guardian = Agent19AIGuardian()
            if not guardian.is_available():
                return {
                    "available": False,
                    "message": "ANTHROPIC_API_KEY 환경변수 설정 필요",
                    "fallback": guardian.explain_vulnerability(
                        request.get("finding",{})),
                }
            return guardian.explain_vulnerability(request.get("finding",{}))
        except Exception as e:
            return _api_error(e)

    @app.post("/api/v1/ai/team-report", tags=["AI Guardian"])
    async def ai_team_report(request: dict = None):
        """AI Guardian — 개발팀 보고서 초안 생성"""
        request = request or {}
        try:
            from agent_ext.agent19_ai_guardian import Agent19AIGuardian
            guardian = Agent19AIGuardian()
            return {
                "report":    guardian.generate_team_report(
                    request.get("findings",[]),
                    project=request.get("project","프로젝트"),
                ),
                "available": guardian.is_available(),
            }
        except Exception as e:
            return _api_error(e)

    @app.get("/api/v1/assets/dashboard", tags=["Asset Risk"])
    async def asset_dashboard():
        """Nexpose-style 자산 위험 대시보드"""
        try:
            from scanner.asset_risk_manager import AssetRiskManager
            mgr = AssetRiskManager()
            return mgr.get_risk_dashboard()
        except Exception as e:
            return _api_error(e)

    @app.post("/api/v1/assets/register", tags=["Asset Risk"])
    async def asset_register(request: dict = None):
        """자산 등록"""
        request = request or {}
        try:
            from scanner.asset_risk_manager import AssetRiskManager
            mgr = AssetRiskManager()
            asset_id = mgr.register_asset(request)
            return {"asset_id": asset_id, "registered": True}
        except Exception as e:
            return _api_error(e)

    @app.post("/api/v1/assets/{asset_id}/vulns", tags=["Asset Risk"])
    async def asset_map_vulns(asset_id: str, request: dict = None):
        """발견 목록 → 자산 매핑"""
        request = request or {}
        try:
            from scanner.asset_risk_manager import AssetRiskManager
            mgr = AssetRiskManager()
            mgr.map_findings_to_assets(request.get("findings",[]), asset_id)
            return {"mapped": True, "asset_id": asset_id}
        except Exception as e:
            return _api_error(e)

    @app.get("/api/v1/assets/remediation", tags=["Asset Risk"])
    async def asset_remediation_queue():
        """수정 대기열 (QRS 순 정렬)"""
        try:
            from scanner.asset_risk_manager import AssetRiskManager
            mgr = AssetRiskManager()
            return {"queue": mgr.remediation_queue(), "stats": mgr.stats()}
        except Exception as e:
            return _api_error(e)


    @app.post("/api/v1/supply-chain/scan", tags=["Supply Chain"])
    async def supply_chain_scan(request: dict = None):
        """공급망 보안 분석 (타이포스쿼팅·악성패키지·SLSA)"""
        request = request or {}
        try:
            from scanner.supply_chain_analyzer import SupplyChainAnalyzer
            analyzer = SupplyChainAnalyzer()
            filepath = request.get("filepath","requirements.txt")
            return {
                "findings": analyzer.analyze_requirements(filepath),
                "slsa":     analyzer.slsa_assessment(),
                "stats":    analyzer.stats(),
            }
        except Exception as e:
            return _api_error(e)

    @app.post("/api/v1/container/scan", tags=["Container"])
    async def container_scan(request: dict = None):
        """컨테이너·Kubernetes 보안 스캔 (CIS Benchmark)"""
        request = request or {}
        try:
            from scanner.container_security import ContainerSecurityScanner
            sc = ContainerSecurityScanner()
            return sc.scan_directory(request.get("path","."))
        except Exception as e:
            return _api_error(e)

    @app.get("/api/v1/container/rules", tags=["Container"])
    async def container_rules():
        """CIS Docker·Kubernetes 보안 규칙 목록"""
        try:
            from scanner.container_security import (
                ContainerSecurityScanner, DOCKERFILE_RULES, K8S_SECURITY_RULES
            )
            sc = ContainerSecurityScanner()
            return {
                **sc.stats(),
                "dockerfile_rules": [
                    {"id":r["id"],"name":r["name"],"severity":r["severity"],"cis_ref":r.get("cis_ref","")}
                    for r in DOCKERFILE_RULES
                ],
                "k8s_rules": [
                    {"id":r["id"],"name":r["name"],"severity":r["severity"],"cis_ref":r.get("cis_ref","")}
                    for r in K8S_SECURITY_RULES
                ],
            }
        except Exception as e:
            return _api_error(e)


    # ── Historical DB: CWE / OWASP / ISMS-P 20년치 ──────────────────────────
    @app.get("/api/v1/history/cwe/{year}", tags=["Historical"])
    async def history_cwe_year(year: int):
        """특정 연도 CWE Top 25"""
        try:
            from cve_pipeline.historical_db import HistoricalDatabase
            db  = HistoricalDatabase()
            return {"year":year,"top25":db.get_cwe_top25(year),"source":"MITRE CWE"}
        except Exception as e:
            return _api_error(e)

    @app.get("/api/v1/history/cwe/trend/{cwe_id}", tags=["Historical"])
    async def history_cwe_trend(cwe_id: str):
        """특정 CWE의 연도별 순위 변화 추이"""
        try:
            from cve_pipeline.historical_db import HistoricalDatabase
            db = HistoricalDatabase()
            return {
                "cwe_id":  cwe_id,
                "trend":   db.cwe_rank_trend(cwe_id),
                "years":   db.available_years("cwe"),
            }
        except Exception as e:
            return _api_error(e)

    @app.get("/api/v1/history/cwe/persistent", tags=["Historical"])
    async def history_cwe_persistent(years: int = 5):
        """최근 N년 연속 Top25 진입 CWE"""
        try:
            from cve_pipeline.historical_db import HistoricalDatabase
            db = HistoricalDatabase()
            return {
                "years":     years,
                "persistent":db.top_persistent_cwes(years),
            }
        except Exception as e:
            return _api_error(e)

    @app.get("/api/v1/history/owasp/{year}", tags=["Historical"])
    async def history_owasp_year(year: int):
        """특정 연도 OWASP Top 10"""
        try:
            from cve_pipeline.historical_db import HistoricalDatabase, OWASP_HISTORY
            db = HistoricalDatabase()
            return {
                "year":   year,
                "items":  db.get_owasp(year),
                "meta":   {k:v for k,v in (OWASP_HISTORY.get(year) or {}).items()
                           if k != "items"},
                "source": "OWASP Foundation",
            }
        except Exception as e:
            return _api_error(e)

    @app.get("/api/v1/history/isms/{year}", tags=["Historical"])
    async def history_isms_year(year: int):
        """특정 연도 ISMS-P 개정 내용"""
        try:
            from cve_pipeline.historical_db import HistoricalDatabase
            db = HistoricalDatabase()
            result = db.get_isms_p(year)
            if not result:
                return {"error":f"{year}년 ISMS-P 데이터 없음"}
            return result
        except Exception as e:
            return _api_error(e)

    @app.get("/api/v1/history/stats", tags=["Historical"])
    async def history_stats():
        """역사 DB 전체 통계"""
        try:
            from cve_pipeline.historical_db import HistoricalDatabase
            db = HistoricalDatabase()
            return db.stats()
        except Exception as e:
            return _api_error(e)

    @app.post("/api/v1/history/update", tags=["Historical"])
    async def history_incremental_update():
        """증분 업데이트 실행 (MITRE CWE API + OWASP GitHub)"""
        try:
            from cve_pipeline.historical_db import HistoricalDatabase
            db  = HistoricalDatabase()
            return db.full_incremental_update()
        except Exception as e:
            return _api_error(e)

    @app.post("/api/v1/history/cwe/upsert", tags=["Historical"])
    async def history_cwe_upsert(request: dict = None):
        """CWE Top25 수동 추가·업데이트"""
        request = request or {}
        try:
            from cve_pipeline.historical_db import HistoricalDatabase
            db = HistoricalDatabase()
            db.upsert_cwe_year(request["year"], request.get("entries",[]))
            return {"updated": True, "year": request["year"]}
        except Exception as e:
            return _api_error(e)

    @app.post("/api/v1/history/isms/upsert", tags=["Historical"])
    async def history_isms_upsert(request: dict = None):
        """ISMS-P 수동 추가·업데이트"""
        request = request or {}
        try:
            from cve_pipeline.historical_db import HistoricalDatabase
            db = HistoricalDatabase()
            db.upsert_isms_p(request["year"], request)
            return {"updated": True, "year": request["year"]}
        except Exception as e:
            return _api_error(e)


    # ══ 보안 표준 이력 DB ═════════════════════════════════════════════════════
    @app.get("/api/v1/standards/cwe/years",  tags=["Standards"])
    async def standards_cwe_years():
        """CWE Top 25 수록 연도 목록 (2019~2025)"""
        try:
            from standards.cwe_historical import CWEHistoricalDB, CWE_TOP25_HISTORICAL
            db = CWEHistoricalDB()
            return {
                "years":        db.get_all_years(),
                "latest":       max(db.get_all_years()),
                "total_entries":len(CWE_TOP25_HISTORICAL)*25,
                "source":       "https://cwe.mitre.org/top25/",
                "download":     "https://cwe.mitre.org/data/downloads.html",
            }
        except Exception as e:
            return _api_error(e)

    @app.get("/api/v1/standards/cwe/{year}", tags=["Standards"])
    async def standards_cwe_year(year: int):
        """특정 연도 CWE Top 25"""
        try:
            from standards.cwe_historical import CWEHistoricalDB
            db = CWEHistoricalDB()
            top25 = db.get_top25(year)
            if not top25:
                return {"error": f"{year}년 데이터 없음"}
            return {"year": year, "top25": top25, "count": len(top25)}
        except Exception as e:
            return _api_error(e)

    @app.get("/api/v1/standards/cwe/trend/{cwe_id}", tags=["Standards"])
    async def standards_cwe_trend(cwe_id: str):
        """CWE 연도별 순위 트렌드 분석"""
        try:
            from standards.cwe_historical import CWEHistoricalDB
            db = CWEHistoricalDB()
            return db.trend_analysis(cwe_id.upper())
        except Exception as e:
            return _api_error(e)

    @app.get("/api/v1/standards/cwe/compare/{year_a}/{year_b}", tags=["Standards"])
    async def standards_cwe_compare(year_a: int, year_b: int):
        """CWE Top 25 두 연도 비교 (신규·퇴출·순위변화)"""
        try:
            from standards.cwe_historical import CWEHistoricalDB
            db = CWEHistoricalDB()
            return db.compare_years(year_a, year_b)
        except Exception as e:
            return _api_error(e)

    @app.get("/api/v1/standards/owasp/versions", tags=["Standards"])
    async def standards_owasp_versions():
        """OWASP Top 10 수록 버전 목록 (2003~2025)"""
        try:
            from standards.owasp_historical import OWASPHistoricalDB, OWASP_HISTORICAL
            db = OWASPHistoricalDB()
            return {
                "versions":     db.get_all_versions(),
                "latest":       max(db.get_all_versions()),
                "owasp_2025_status":"RC1 (2025-11-06 발표)",
                "source":       "https://owasp.org/Top10/",
                "changes_2025": {
                    "new":    ["A03:2025 Software Supply Chain Failures",
                               "A10:2025 Mishandling of Exceptional Conditions"],
                    "moved_up":   "A02 Security Misconfiguration (#5→#2)",
                    "ssrf_merged":"SSRF → A01 Broken Access Control 통합",
                },
            }
        except Exception as e:
            return _api_error(e)

    @app.get("/api/v1/standards/owasp/{year}", tags=["Standards"])
    async def standards_owasp_year(year: int):
        """특정 연도 OWASP Top 10"""
        try:
            from standards.owasp_historical import OWASPHistoricalDB
            db = OWASPHistoricalDB()
            items = db.get_version(year)
            if not items:
                return {"error": f"{year}년 데이터 없음"}
            return {
                "year":    year,
                "items":   items,
                "changes": db.what_changed(year),
            }
        except Exception as e:
            return _api_error(e)

    @app.get("/api/v1/standards/owasp/cwe/{cwe_id}", tags=["Standards"])
    async def standards_owasp_by_cwe(cwe_id: str):
        """CWE → OWASP 매핑 (모든 버전)"""
        try:
            from standards.owasp_historical import OWASPHistoricalDB
            db = OWASPHistoricalDB()
            return {"cwe_id": cwe_id, "owasp_items": db.find_by_cwe(cwe_id.upper())}
        except Exception as e:
            return _api_error(e)

    @app.get("/api/v1/standards/isms/versions", tags=["Standards"])
    async def standards_isms_versions():
        """ISMS-P 연도별 버전 목록 (2013~2026)"""
        try:
            from standards.isms_historical import ISMSHistoricalDB
            db = ISMSHistoricalDB()
            return {
                **db.stats(),
                "timeline": db.get_timeline(),
                "legal":    db.get_legal_framework(),
            }
        except Exception as e:
            return _api_error(e)

    @app.get("/api/v1/standards/isms/{year}", tags=["Standards"])
    async def standards_isms_year(year: int):
        """특정 연도 ISMS-P 인증기준 상세"""
        try:
            from standards.isms_historical import ISMSHistoricalDB
            db = ISMSHistoricalDB()
            v = db.get_version(year)
            if not v:
                return {"error": f"{year}년 데이터 없음"}
            return v
        except Exception as e:
            return _api_error(e)

    @app.get("/api/v1/standards/isms/trend", tags=["Standards"])
    async def standards_isms_trend():
        """ISMS-P 통제 기준 수 연도별 변화 추이"""
        try:
            from standards.isms_historical import ISMSHistoricalDB
            db = ISMSHistoricalDB()
            return {
                "trend":    db.trend_controls_count(),
                "compare":  db.compare_versions(2023, 2026),
            }
        except Exception as e:
            return _api_error(e)

    @app.post("/api/v1/standards/update", tags=["Standards"])
    async def standards_update_all(request: dict = None):
        """전체 표준 증분 업데이트 실행"""
        request = request or {}
        try:
            from standards.standards_updater import StandardsUpdater
            upd = StandardsUpdater()
            return upd.run_all(force=request.get("force",False))
        except Exception as e:
            return _api_error(e)

    @app.get("/api/v1/standards/stats", tags=["Standards"])
    async def standards_full_stats():
        """전체 표준 DB 통합 통계"""
        try:
            from standards.standards_updater import StandardsUpdater
            upd = StandardsUpdater()
            return upd.full_stats()
        except Exception as e:
            return _api_error(e)

    @app.get("/api/v1/standards/update/schedule", tags=["Standards"])
    async def standards_update_schedule():
        """업데이트 스케줄 현황"""
        try:
            from standards.standards_updater import StandardsUpdater
            upd = StandardsUpdater()
            return {"schedule": upd.get_schedule(), "history": upd.get_history(10)}
        except Exception as e:
            return _api_error(e)


    # ── Zero-Day Intel + PQC + Updater ──────────────────────────────────────────
    @app.post("/api/v1/zeroday/fetch", tags=["Zero-Day"])
    async def zeroday_fetch():
        """CISA KEV Zero-Day 피드 수집"""
        try:
            from scanner.zeroday_intel import ZeroDayIntelligence
            zd = ZeroDayIntelligence()
            return {"fetched": len(zd.fetch_kev_feed()), "source":"CISA KEV"}
        except Exception as e:
            return _api_error(e)

    @app.get("/api/v1/zeroday/active", tags=["Zero-Day"])
    async def zeroday_active(min_score: float = 40.0):
        """활성 Zero-Day 목록"""
        try:
            from scanner.zeroday_intel import ZeroDayIntelligence
            zd = ZeroDayIntelligence()
            return {"active": zd.get_active_zero_days(min_score), "stats": zd.stats()}
        except Exception as e:
            return _api_error(e)

    @app.get("/api/v1/zeroday/kr-risk", tags=["Zero-Day"])
    async def zeroday_kr_risk():
        """한국 공공기관 고위험 Zero-Day"""
        try:
            from scanner.zeroday_intel import ZeroDayIntelligence, HIGH_RISK_PRODUCTS
            zd = ZeroDayIntelligence()
            return {
                "high_risk": zd.get_kr_high_risk(),
                "kr_products": list(HIGH_RISK_PRODUCTS.keys()),
            }
        except Exception as e:
            return _api_error(e)

    @app.post("/api/v1/pqc/scan", tags=["PQC"])
    async def pqc_scan(request: dict = None):
        """Post-Quantum Cryptography 감사"""
        request = request or {}
        try:
            from scanner.quantum_safe_auditor import QuantumSafeAuditor
            auditor = QuantumSafeAuditor()
            return auditor.scan_directory(request.get("path","."))
        except Exception as e:
            return _api_error(e)

    @app.get("/api/v1/pqc/check/{algorithm}", tags=["PQC"])
    async def pqc_check_algorithm(algorithm: str):
        """알고리즘 양자 안전성 확인"""
        try:
            from scanner.quantum_safe_auditor import QuantumSafeAuditor
            return QuantumSafeAuditor().check_algorithm_safety(algorithm)
        except Exception as e:
            return _api_error(e)

    @app.get("/api/v1/pqc/migration-guide", tags=["PQC"])
    async def pqc_migration_guide():
        """PQC 전환 로드맵 (NIST FIPS 203/204/205)"""
        try:
            from scanner.quantum_safe_auditor import QuantumSafeAuditor, NIST_PQC_RECOMMENDED
            return {
                "guide": QuantumSafeAuditor().get_migration_guide(),
                "nist_pqc": NIST_PQC_RECOMMENDED,
            }
        except Exception as e:
            return _api_error(e)

    @app.get("/api/v1/updater/status", tags=["System"])
    async def updater_status():
        """Continuous Updater 스케줄 상태"""
        try:
            from global_intel.collectors.continuous_updater import (
                ContinuousUpdater, PRIORITY_SCHEDULE)
            u = ContinuousUpdater()
            return {"schedule": u.get_schedule_status(), "priorities": PRIORITY_SCHEDULE}
        except Exception as e:
            return _api_error(e)

    @app.post("/api/v1/updater/run", tags=["System"])
    async def updater_run(request: dict = None):
        """증분 업데이터 1회 실행"""
        request = request or {}
        try:
            from global_intel.collectors.continuous_updater import ContinuousUpdater
            u  = ContinuousUpdater()
            mp = request.get("max_priority", 2)
            return {"results": u.run_once(mp), "ran_priorities": mp}
        except Exception as e:
            return _api_error(e)

    @app.get("/api/v1/rules/multilang", tags=["Rules"])
    async def rules_multilang():
        """멀티언어 보안 규칙 목록 (Kotlin·Swift·Rust·TypeScript·R)"""
        try:
            from rules.world_class.ultra_rules_multilang import MULTILANG_RULES_DICTS
            from collections import Counter
            by_lang = Counter(r["language"] for r in MULTILANG_RULES_DICTS)
            return {
                "total":   len(MULTILANG_RULES_DICTS),
                "by_lang": dict(by_lang),
                "rules":   MULTILANG_RULES_DICTS,
            }
        except Exception as e:
            return _api_error(e)


    # ── WebSocket 실시간 스캔 스트리밍 ─────────────────────────────────────────
    @app.websocket("/ws/scan-live")
    async def ws_scan_live(websocket):
        """실시간 스캔 결과 WebSocket 스트리밍"""
        import json as _json
        if not _ws_origin_ok(websocket):
            await websocket.close(code=1008)   # 교차 출처 핸드셰이크 거부(CWE-1385)
            return
        await websocket.accept()
        try:
            data    = await websocket.receive_json()
            path    = data.get("path",".")
            max_f   = data.get("max_files",100)
            from scanner.multilang_scanner import MultiLangScanner
            scanner = MultiLangScanner()
            await websocket.send_json({
                "type":"start","message":f"스캔 시작: {path}",
                "rules": scanner.supported_languages()["total"],
            })
            from pathlib import Path as _P
            from rules.world_class import ALL_ULTRA_RULES
            scanned = crit = 0
            all_exts = [e for exts in scanner.supported_languages()["extensions"].values() for e in exts]
            for f in _P(path).rglob("*"):
                if scanned >= max_f: break
                if not f.is_file(): continue
                if any(s in str(f) for s in ["__pycache__",".git","node_modules"]): continue
                if f.suffix.lower() not in all_exts and f.name not in all_exts: continue
                findings = scanner.scan_file(str(f))
                scanned += 1
                if findings:
                    crit += sum(1 for fi in findings if fi.get("severity")=="CRITICAL")
                    await websocket.send_json({
                        "type":    "findings",
                        "file":    str(f),
                        "count":   len(findings),
                        "critical":sum(1 for fi in findings if fi.get("severity")=="CRITICAL"),
                        "findings":findings[:5],
                    })
            await websocket.send_json({
                "type":"done","scanned":scanned,"total_critical":crit,
                "message":f"스캔 완료: {scanned}개 파일",
            })
        except Exception as e:
            try:
                await websocket.send_json({"type": "error", "message": _api_error(e)["error_ref"]})
            except Exception:
                pass
        finally:
            await websocket.close()

    @app.post("/api/v1/scan/multilang", tags=["Scanner"])
    async def scan_multilang(request: dict = None):
        """멀티언어 통합 스캔 (Kotlin·Swift·Rust·TypeScript 포함)"""
        request = request or {}
        try:
            from scanner.multilang_scanner import MultiLangScanner
            s = MultiLangScanner()
            return s.scan_directory(
                request.get("path","."),
                max_files=request.get("max_files",100),
            )
        except Exception as e:
            return _api_error(e)

    @app.get("/api/v1/rules/supported-languages", tags=["Scanner"])
    async def scan_languages():
        """지원 언어 목록 (24개)"""
        try:
            from scanner.multilang_scanner import MultiLangScanner
            return MultiLangScanner().supported_languages()
        except Exception as e:
            return _api_error(e)


    # ── 누락 라우트 보완 ─────────────────────────────────────────────────────────
    from fastapi.responses import HTMLResponse as _HR

    @app.get("/", include_in_schema=False)
    async def root_home():
        from fastapi.responses import HTMLResponse as _HR3
        html = r"""<!DOCTYPE html>
<html lang="ko"><head>
<meta charset="UTF-8"><title>NextSAST v7.1.0 — 보안 점검</title>
<meta name="viewport" content="width=device-width,initial-scale=1">
<style>
:root{--bg:#05080f;--bg2:#0d1220;--bg3:#111827;--bg4:#0a1018;--border:#1e2d45;
  --blue:#00d4ff;--green:#00ff88;--orange:#ff6b35;--red:#ff3b5c;
  --purple:#a855f7;--yellow:#ffd700;--cyan:#06b6d4;--text:#e2e8f0;--dim:#64748b}
*{box-sizing:border-box;margin:0;padding:0}
body{background:var(--bg);color:var(--text);font-family:'Segoe UI',sans-serif;height:100vh;display:flex;flex-direction:column;overflow:hidden}
.hdr{background:var(--bg2);border-bottom:1px solid var(--border);padding:10px 22px;display:flex;align-items:center;gap:10px;flex-shrink:0}
.logo{font-size:1.25rem;font-weight:900;color:var(--blue);font-family:monospace}
.ver{background:rgba(0,212,255,.12);color:var(--blue);border:1px solid rgba(0,212,255,.3);padding:2px 8px;border-radius:4px;font-size:10px;font-weight:700}
.nav{display:flex;gap:4px;margin-left:auto}
.nav a{color:var(--dim);font-size:11px;padding:4px 10px;border-radius:5px;text-decoration:none;border:1px solid transparent}
.nav a:hover{color:var(--text);background:var(--bg3);border-color:var(--border)}
.wrap{display:grid;grid-template-columns:290px 1fr;flex:1;overflow:hidden}
/* 사이드바 */
.side{background:var(--bg2);border-right:1px solid var(--border);padding:14px;overflow-y:auto;display:flex;flex-direction:column;gap:12px}
.stitle{font-size:10px;color:var(--dim);text-transform:uppercase;letter-spacing:.5px;margin-bottom:5px}
.path-row{display:flex;gap:6px}
.path-in{flex:1;background:var(--bg3);border:1px solid var(--border);color:var(--text);padding:8px 10px;border-radius:6px;font-size:12px;outline:none}
.path-in:focus{border-color:var(--blue)}
.btn-browse{background:var(--bg3);border:1px solid var(--border);color:var(--text);padding:8px 11px;border-radius:6px;font-size:13px;cursor:pointer}
.btn-browse:hover{border-color:var(--blue)}
.opts{display:grid;grid-template-columns:1fr 1fr;gap:5px}
.opt{background:var(--bg3);border:1px solid var(--border);border-radius:6px;padding:7px 9px;cursor:pointer}
.opt.on{border-color:var(--blue);background:rgba(0,212,255,.05)}
.opt .ol{font-size:10px;color:var(--dim)}
.opt .on2{font-size:11.5px;font-weight:700;color:var(--text);margin-top:1px}
.opt.on .on2{color:var(--blue)}
.btn-scan{width:100%;background:var(--blue);color:#000;border:none;padding:10px;border-radius:8px;font-size:13px;font-weight:700;cursor:pointer}
.btn-scan:hover{opacity:.88}
.btn-scan:disabled{opacity:.35;cursor:not-allowed}
/* 진행 */
.prog-panel{background:var(--bg3);border:1px solid var(--border);border-radius:8px;padding:11px;display:none}
.prog-step{display:flex;align-items:center;gap:7px;font-size:11px;color:var(--dim);padding:2.5px 0}
.prog-step.done{color:var(--green)}
.prog-step.active{color:var(--blue)}
.prog-step.err{color:var(--red)}
.pbar-w{background:var(--bg2);border-radius:4px;height:4px;margin-top:7px;overflow:hidden}
.pbar{height:4px;background:var(--blue);border-radius:4px;width:0%;transition:width .35s}
/* 빠른 조회 */
.qbtns{display:flex;flex-direction:column;gap:4px}
.qbtn{background:var(--bg3);border:1px solid var(--border);color:var(--dim);padding:7px 10px;border-radius:6px;font-size:11.5px;cursor:pointer;text-align:left}
.qbtn:hover{color:var(--blue);border-color:var(--blue)}
/* 메인 */
.main{padding:18px;overflow-y:auto}
.empty{height:100%;display:flex;flex-direction:column;align-items:center;justify-content:center;gap:10px;color:var(--dim)}
/* 요약 */
.summary{display:grid;grid-template-columns:repeat(5,1fr);gap:8px;margin-bottom:16px}
.sc{background:var(--bg3);border:1px solid var(--border);border-radius:8px;padding:10px 12px}
.sn{font-size:1.6rem;font-weight:700;font-family:monospace}
.sl{font-size:10px;color:var(--dim);margin-top:1px}
/* 필터 */
.ftabs{display:flex;gap:5px;margin-bottom:10px;align-items:center;flex-wrap:wrap}
.ftabs h2{font-size:13px;font-weight:700;margin-right:auto}
.ftab{padding:3px 10px;border-radius:20px;font-size:11px;cursor:pointer;border:1px solid var(--border);background:var(--bg3);color:var(--dim)}
.ftab.on{border-color:var(--blue);color:var(--blue);background:rgba(0,212,255,.05)}
/* 발견 카드 */
.fc{background:var(--bg3);border:1px solid var(--border);border-radius:10px;margin-bottom:10px;overflow:hidden}
.fc-head{padding:12px 14px;cursor:pointer;display:flex;align-items:center;gap:8px}
.fc-head:hover{background:rgba(255,255,255,.02)}
.sev{padding:2px 8px;border-radius:3px;font-size:10px;font-weight:700;border:1px solid;flex-shrink:0}
.CRITICAL{background:rgba(255,59,92,.12);color:var(--red);border-color:rgba(255,59,92,.3)}
.HIGH{background:rgba(255,107,53,.12);color:var(--orange);border-color:rgba(255,107,53,.3)}
.MEDIUM{background:rgba(255,215,0,.08);color:var(--yellow);border-color:rgba(255,215,0,.2)}
.LOW{background:rgba(100,116,139,.1);color:var(--dim);border-color:rgba(100,116,139,.3)}
.cat-tag{font-size:10px;padding:1px 7px;border-radius:3px;font-weight:700;border:1px solid}
.fc-rule{font-size:12.5px;font-weight:700}
.fc-file{font-size:11px;color:var(--dim);margin-left:auto;font-family:monospace;text-align:right;max-width:300px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.fc-chevron{color:var(--dim);font-size:12px;flex-shrink:0;transition:transform .2s}
.fc.open .fc-chevron{transform:rotate(90deg)}
/* 상세 패널 */
.fc-body{display:none;border-top:1px solid var(--border);padding:14px}
.fc.open .fc-body{display:block}
/* 탭 */
.dtabs{display:flex;gap:0;margin-bottom:12px;border-bottom:1px solid var(--border)}
.dtab{padding:7px 14px;font-size:11.5px;cursor:pointer;color:var(--dim);border-bottom:2px solid transparent;margin-bottom:-1px}
.dtab.on{color:var(--blue);border-bottom-color:var(--blue)}
.dtab:hover{color:var(--text)}
.dpanel{display:none}
.dpanel.on{display:block}
/* 정보 그리드 */
.igrid{display:grid;grid-template-columns:repeat(3,1fr);gap:8px;margin-bottom:10px}
.icard{background:var(--bg4);border:1px solid var(--border);border-radius:7px;padding:9px 11px}
.ik{font-size:10px;color:var(--dim);margin-bottom:3px;font-weight:600;text-transform:uppercase;letter-spacing:.3px}
.iv{font-size:12px;font-weight:700}
.iv a{color:var(--blue);text-decoration:none}
.iv a:hover{text-decoration:underline}
/* 배지 묶음 */
.badge-row{display:flex;flex-wrap:wrap;gap:5px;margin-bottom:10px}
.badge{padding:3px 9px;border-radius:4px;font-size:11px;font-weight:700;border:1px solid}
.b-red{background:rgba(255,59,92,.1);color:var(--red);border-color:rgba(255,59,92,.25)}
.b-orange{background:rgba(255,107,53,.1);color:var(--orange);border-color:rgba(255,107,53,.25)}
.b-blue{background:rgba(0,212,255,.1);color:var(--blue);border-color:rgba(0,212,255,.25)}
.b-green{background:rgba(0,255,136,.08);color:var(--green);border-color:rgba(0,255,136,.2)}
.b-purple{background:rgba(168,85,247,.1);color:var(--purple);border-color:rgba(168,85,247,.25)}
.b-yellow{background:rgba(255,215,0,.08);color:var(--yellow);border-color:rgba(255,215,0,.2)}
.b-cyan{background:rgba(6,182,212,.1);color:var(--cyan);border-color:rgba(6,182,212,.25)}
.b-gray{background:rgba(100,116,139,.1);color:var(--dim);border-color:rgba(100,116,139,.2)}
/* 설명 박스 */
.desc-box{background:var(--bg4);border:1px solid var(--border);border-radius:7px;padding:10px 12px;margin-bottom:8px}
.desc-hd{font-size:11px;font-weight:700;margin-bottom:5px}
.desc-tx{font-size:12px;color:#94a3b8;line-height:1.7}
/* 코드 박스 */
.code-box{background:#050810;border:1px solid var(--border);border-radius:7px;padding:10px 12px;margin-bottom:8px}
.code-hd{font-size:10px;color:var(--dim);margin-bottom:5px;font-weight:600}
pre{font-family:'Consolas','Courier New',monospace;font-size:11.5px;color:#a5b4fc;white-space:pre-wrap;line-height:1.6}
/* ISMS 테이블 */
.isms-table{width:100%;border-collapse:collapse;font-size:11.5px}
.isms-table th{background:var(--bg2);padding:6px 10px;text-align:left;font-size:10px;color:var(--blue);font-weight:700;text-transform:uppercase}
.isms-table td{padding:6px 10px;border-bottom:1px solid rgba(30,45,69,.3)}
.isms-table tr:last-child td{border-bottom:none}
/* 모달 */
.modal-bg{position:fixed;inset:0;background:rgba(0,0,0,.75);z-index:999;display:none;align-items:center;justify-content:center}
.modal-bg.show{display:flex}
.modal{background:var(--bg2);border:1px solid var(--border);border-radius:12px;width:500px;max-height:78vh;display:flex;flex-direction:column;overflow:hidden}
.m-hdr{padding:13px 16px;border-bottom:1px solid var(--border);display:flex;align-items:center;gap:8px}
.m-hdr h3{font-size:13px;font-weight:700;flex:1}
.m-close{background:none;border:none;color:var(--dim);font-size:18px;cursor:pointer;line-height:1}
.m-path{padding:8px 16px;background:var(--bg3);border-bottom:1px solid var(--border);font-size:11px;color:var(--dim);font-family:monospace}
.m-list{flex:1;overflow-y:auto;padding:6px}
.fb-item{display:flex;align-items:center;gap:9px;padding:7px 11px;border-radius:6px;cursor:pointer;font-size:12px}
.fb-item:hover{background:var(--bg3)}
.m-foot{padding:11px 16px;border-top:1px solid var(--border);display:flex;gap:8px;align-items:center}
.m-cur{flex:1;font-size:11px;color:var(--dim);font-family:monospace;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.btn-sel{background:var(--blue);color:#000;border:none;padding:8px 16px;border-radius:6px;font-size:12px;font-weight:700;cursor:pointer}
::-webkit-scrollbar{width:5px}
::-webkit-scrollbar-track{background:var(--bg2)}
::-webkit-scrollbar-thumb{background:var(--border);border-radius:3px}
</style></head>
<body>

<div class="hdr">
  <span class="logo">NextSAST</span>
  <span class="ver">v7.1.0</span>
  <span style="font-size:11px;color:var(--dim)">OmniSAST Quantum Defense</span>
  <div class="nav">
    <a href="/docs">📡 API</a>
    <a href="/health">💚 상태</a>
    <a href="/api/v1/omnicve/cwe/top25" target="_blank">⚛️ CWE</a>
    <a href="/api/v1/kisa/guides" target="_blank">🇰🇷 KISA</a>
  </div>
</div>
<!-- 수집 상태 배너 -->
<div id="collectBanner" style="background:var(--bg2);border-bottom:1px solid var(--border);
  padding:7px 22px;display:flex;align-items:center;gap:16px;font-size:11.5px;flex-shrink:0">
  <span style="color:var(--dim);font-weight:700">🌐 실시간 위협 DB</span>
  <span id="cb-kev"  style="color:var(--dim)">CISA KEV: 로딩 중...</span>
  <span id="cb-nvd"  style="color:var(--dim)">NVD: 로딩 중...</span>
  <span id="cb-circl"style="color:var(--dim)">CIRCL: 로딩 중...</span>
  <span id="cb-spinner" style="color:var(--blue);margin-left:4px">⟳</span>
  <button onclick="manualCollect()" style="margin-left:auto;background:none;border:1px solid var(--border);
    color:var(--dim);padding:3px 10px;border-radius:4px;font-size:11px;cursor:pointer"
    title="수동 수집 재시작">🔄 재수집</button>
</div>

<div class="wrap">
<div class="side">

  <div>
    <div class="stitle">🔍 취약점 점검</div>
    <div class="path-row" style="margin-bottom:7px">
      <input class="path-in" id="pathIn" placeholder="폴더 경로 또는 📂 불러오기">
      <button class="btn-browse" onclick="openBrowser()" title="폴더 탐색">📂</button>
    </div>
    <div class="opts" style="margin-bottom:9px">
      <div class="opt on" id="o-sast"      onclick="togOpt(this,'sast')">     <div class="ol">코드 SAST</div><div class="on2">🔬 정적분석</div></div>
      <div class="opt on" id="o-pqc"       onclick="togOpt(this,'pqc')">      <div class="ol">양자내성암호</div><div class="on2">🔐 PQC</div></div>
      <div class="opt on" id="o-supply"    onclick="togOpt(this,'supply')">   <div class="ol">공급망보안</div><div class="on2">📦 Supply</div></div>
      <div class="opt on" id="o-container" onclick="togOpt(this,'container')"><div class="ol">컨테이너</div><div class="on2">🐳 Docker/K8s</div></div>
    </div>
    <button class="btn-scan" id="scanBtn" onclick="startScan()">🔍 점검 시작</button>
  </div>

  <div class="prog-panel" id="progPanel">
    <div style="font-size:11px;font-weight:700;color:var(--text);margin-bottom:7px">📊 점검 진행 상황</div>
    <div id="progSteps"></div>
    <div class="pbar-w"><div class="pbar" id="pbar"></div></div>
    <div id="progMsg" style="font-size:11px;color:var(--dim);margin-top:6px"></div>
  </div>

  <div>
    <div class="stitle">⚡ 빠른 조회</div>
    <div class="qbtns">
      <button class="qbtn" onclick="quick('cwe')">📋 CWE Top 25 (2023)</button>
      <button class="qbtn" onclick="quick('owasp')">🌐 OWASP Top 10 (2021)</button>
      <button class="qbtn" onclick="quick('kisa')">🇰🇷 KISA 보안가이드 17개</button>
      <button class="qbtn" onclick="quick('pqc')">🔐 PQC 마이그레이션 가이드</button>
      <button class="qbtn" onclick="quick('apt')">🎯 KR APT 위협 프로파일</button>
      <button class="qbtn" onclick="quick('kev')">⚡ CISA KEV 최신 위협</button>
    </div>
  </div>
</div>

<div class="main" id="mainArea">
  <div class="empty" id="emptyState">
    <div style="font-size:3.5rem;opacity:.15">🛡️</div>
    <div style="font-size:1.05rem;font-weight:700;color:var(--text)">점검 대기 중</div>
    <div style="font-size:12px;line-height:1.9;text-align:center;color:var(--dim)">
      📂 불러오기로 프로젝트 폴더 선택<br>
      ☑️ 점검 항목 선택 후 점검 시작<br>
      📊 각 취약점의 CWE·OWASP·ISMS-P·KISA 상세 정보 확인
    </div>
  </div>
  <div id="results" style="display:none"></div>
</div>
</div>

<!-- 폴더 브라우저 -->
<div class="modal-bg" id="mbg" onclick="if(event.target===this)closeBrowser()">
  <div class="modal">
    <div class="m-hdr"><span>📂</span><h3>폴더 선택</h3><button class="m-close" onclick="closeBrowser()">✕</button></div>
    <div class="m-path" id="mpath">로딩 중...</div>
    <div class="m-list" id="mlist"></div>
    <div class="m-foot"><span class="m-cur" id="mcur">-</span><button class="btn-sel" onclick="selPath()">이 폴더 선택</button></div>
  </div>
</div>

<script>
const opts={sast:true,pqc:true,supply:true,container:true};
let allFindings=[], curFilter='ALL', curBrPath='';

function togOpt(el,k){ opts[k]=!opts[k]; el.classList.toggle('on',opts[k]); }

// ── 폴더 브라우저 ─────────────────────────────────────────────────
async function openBrowser(){
  document.getElementById('mbg').classList.add('show');
  const res = await fetch('/api/v1/fs/drives').then(r=>r.json()).catch(()=>({drives:[],platform:'Windows'}));
  const isWin = (res.platform||'').toLowerCase().includes('win');
  if(res.drives && res.drives.length > 0){
    await loadDir(res.drives[0].path);
  } else {
    // 드라이브 목록 표시 실패 시 직접 입력 안내
    document.getElementById('mpath').textContent = '드라이브 로딩 실패';
    document.getElementById('mlist').innerHTML =
      '<div style="padding:16px;color:var(--dim);font-size:12px">경로를 직접 입력하거나 아래에서 탐색하세요</div>';
  }
}
function closeBrowser(){ document.getElementById('mbg').classList.remove('show'); }

async function loadDir(path){
  document.getElementById('mpath').textContent = path;
  document.getElementById('mcur').textContent  = path;
  curBrPath = path;
  document.getElementById('mlist').innerHTML =
    '<div style="padding:16px;text-align:center;color:var(--dim);font-size:12px">불러오는 중...</div>';

  let res;
  try{
    const resp = await fetch('/api/v1/fs/list', {
      method: 'POST',
      headers: {'Content-Type':'application/json'},
      body: JSON.stringify({path: path})
    });
    res = await resp.json();
  } catch(e){
    document.getElementById('mlist').innerHTML =
      '<div style="padding:16px;color:var(--red);font-size:12px">❌ 오류: ' + e.message + '</div>';
    return;
  }

  if(res.error && !res.items?.length){
    document.getElementById('mlist').innerHTML =
      '<div style="padding:16px;color:var(--red);font-size:12px">⚠️ ' + res.error + '</div>';
    return;
  }

  const list = document.getElementById('mlist');
  list.innerHTML = '';

  // 상위 폴더 버튼
  if(res.parent){
    const up = document.createElement('div');
    up.className = 'fb-item';
    up.innerHTML = '<span>⬆️</span><span style="color:var(--blue)">.. 상위 폴더 (' + res.parent + ')</span>';
    up.dataset.path = res.parent;
    up.addEventListener('click', function(){ loadDir(this.dataset.path); });
    list.appendChild(up);
  }

  // 폴더 목록
  if(!res.items || res.items.length === 0){
    list.innerHTML += '<div style="padding:12px 16px;color:var(--dim);font-size:12px">빈 폴더입니다</div>';
    return;
  }
  res.items.forEach(function(item){
    const el = document.createElement('div');
    el.className = 'fb-item';
    el.innerHTML = '<span>📁</span><span>' + item.name + '</span>';
    el.dataset.path = item.path;
    el.addEventListener('click', function(){ loadDir(this.dataset.path); });
    list.appendChild(el);
  });
}

function selPath(){
  document.getElementById('pathIn').value = curBrPath;
  closeBrowser();
}

// ── 스캔 ─────────────────────────────────────────────────────────
const STEPS=[
  {k:'sast',    icon:'🔬', label:'SAST 코드 분석 (CWE·KISA·ISMS-P 풍부화)',  url:'/api/v1/scan/full',          body:p=>({path:p,max_files:500})},
  {k:'pqc',     icon:'🔐', label:'PQC 양자내성 감사 (NIST FIPS 203/204/205)', url:'/api/v1/pqc/scan',           body:p=>({path:p})},
  {k:'supply',  icon:'📦', label:'공급망 보안 점검 (SLSA · 타이포스쿼팅)',     url:'/api/v1/supply-chain/scan',  body:p=>({path:p})},
  {k:'container',icon:'🐳',label:'컨테이너 보안 (CIS Docker · K8s)',          url:'/api/v1/container/scan',     body:p=>({path:p})},
];

function setStep(i,state,extra=''){
  const el=document.getElementById('ps'+i); if(!el) return;
  const icons={wait:'⬜',active:'🔄',done:'✅',err:'❌',skip:'⏭️'};
  el.className='prog-step '+state;
  el.innerHTML=`<span>${icons[state]}</span><span>${STEPS[i].label}${extra?'  <strong>'+extra+'</strong>':''}</span>`;
}

async function startScan(){
  const path=document.getElementById('pathIn').value.trim();
  if(!path){alert('폴더 경로를 입력하거나 📂 불러오기로 선택하세요.');return;}
  const active=STEPS.filter(s=>opts[s.k]);
  if(!active.length){alert('점검 항목을 하나 이상 선택하세요.');return;}

  document.getElementById('scanBtn').disabled=true;
  document.getElementById('emptyState').style.display='none';
  document.getElementById('results').style.display='none';
  allFindings=[];

  const panel=document.getElementById('progPanel');
  panel.style.display='block';
  let sh='';
  STEPS.forEach((s,i)=>{ sh+=`<div class="prog-step ${opts[s.k]?'wait':'skip'}" id="ps${i}"><span>${opts[s.k]?'⬜':'⏭️'}</span><span>${s.label}${opts[s.k]?'':' (건너뜀)'}</span></div>`; });
  document.getElementById('progSteps').innerHTML=sh;
  document.getElementById('pbar').style.width='0%';
  document.getElementById('progMsg').textContent='점검 준비 중...';

  let done=0;
  for(let i=0;i<STEPS.length;i++){
    const s=STEPS[i];
    if(!opts[s.k]) continue;
    setStep(i,'active');
    document.getElementById('progMsg').textContent=`${s.label} 진행 중...`;
    try{
      const res=await fetch(s.url,{method:'POST',headers:{'Content-Type':'application/json'},
        body:JSON.stringify(s.body(path))}).then(r=>r.json());
      const cat=s.k.toUpperCase();
      const fs=(res.findings||[]).map(f=>({...f,_cat:cat}));
      allFindings.push(...fs);
      done++;
      document.getElementById('pbar').style.width=Math.round(done/active.length*100)+'%';
      setStep(i,'done',`— ${fs.length}건 발견`);
      document.getElementById('progMsg').textContent=`${done}/${active.length} 완료 · 누적 발견 ${allFindings.length}건`;
    }catch(e){ setStep(i,'err','— 오류: '+e.message); }
  }

  const crit=allFindings.filter(f=>f.severity==='CRITICAL').length;
  const high=allFindings.filter(f=>f.severity==='HIGH').length;
  document.getElementById('pbar').style.width='100%';
  document.getElementById('progMsg').innerHTML=
    `<strong style="color:var(--green)">✅ 점검 완료</strong> — 총 ${allFindings.length}건 (CRITICAL:${crit}, HIGH:${high})`;
  document.getElementById('scanBtn').disabled=false;
  renderResults();
}

// ── 결과 렌더링 ───────────────────────────────────────────────────
function renderResults(){
  const bySev={CRITICAL:0,HIGH:0,MEDIUM:0,LOW:0};
  allFindings.forEach(f=>{ const s=f.severity||'MEDIUM'; bySev[s]=(bySev[s]||0)+1; });
  const filtered=curFilter==='ALL'?allFindings:allFindings.filter(f=>(f.severity||'MEDIUM')===curFilter);

  // 언어 통계
  const byLang={};
  allFindings.forEach(f=>{ if(f.language){ byLang[f.language]=(byLang[f.language]||0)+1; }});
  const langBadges=Object.entries(byLang).sort((a,b)=>b[1]-a[1]).slice(0,5)
    .map(([l,c])=>`<span class="badge b-gray">${l} ${c}</span>`).join('');

  const sevColors={CRITICAL:'var(--red)',HIGH:'var(--orange)',MEDIUM:'var(--yellow)',LOW:'var(--dim)'};
  const sevBorders={CRITICAL:'rgba(255,59,92,.3)',HIGH:'rgba(255,107,53,.3)',MEDIUM:'rgba(255,215,0,.2)',LOW:'rgba(100,116,139,.2)'};

  document.getElementById('results').style.display='block';
  document.getElementById('results').innerHTML=`
<div class="summary">
  ${['CRITICAL','HIGH','MEDIUM','LOW'].map(s=>`
  <div class="sc" style="${bySev[s]>0?`border-color:${sevBorders[s]}`:''}">
    <div class="sn" style="color:${bySev[s]>0?sevColors[s]:'var(--dim)'}">${bySev[s]}</div>
    <div class="sl">${s}</div>
  </div>`).join('')}
  <div class="sc">
    <div class="sn" style="color:var(--blue)">${allFindings.length}</div>
    <div class="sl">전체 발견</div>
  </div>
</div>
${langBadges?`<div class="badge-row" style="margin-bottom:10px">${langBadges}</div>`:''}
<div class="ftabs">
  <h2>발견된 취약점 (${filtered.length}/${allFindings.length})</h2>
  ${['ALL','CRITICAL','HIGH','MEDIUM','LOW'].map(s=>`
  <div class="ftab ${curFilter===s?'on':''}" onclick="setF('${s}')">${s}${s==='ALL'?'':` <strong>${bySev[s]||0}</strong>`}</div>`).join('')}
</div>
${filtered.length===0?`<div class="empty" style="height:120px"><div>✅</div><div style="color:var(--text)">발견 없음</div></div>`:''}
${filtered.map((f,i)=>buildCard(f,i)).join('')}`;
}

function buildCard(f,i){
  const sev=f.severity||'MEDIUM';
  const catColor={SAST:'rgba(168,85,247,.1)',PQC:'rgba(255,59,92,.1)',SUPPLY:'rgba(0,212,255,.1)',CONTAINER:'rgba(6,182,212,.1)'};
  const catBorder={SAST:'rgba(168,85,247,.3)',PQC:'rgba(255,59,92,.3)',SUPPLY:'rgba(0,212,255,.3)',CONTAINER:'rgba(6,182,212,.3)'};
  const catText={SAST:'var(--purple)',PQC:'var(--red)',SUPPLY:'var(--blue)',CONTAINER:'var(--cyan)'};
  const cat=f._cat||'SAST';
  const fname=(f.filepath||'').replace(/\\\\/g,'/').split('/').pop();

  // 배지 구성
  const badges=[];
  if(f.cwe)      badges.push(`<span class="badge b-orange" title="Common Weakness Enumeration"><a href="https://cwe.mitre.org/data/definitions/${f.cwe.replace('CWE-','')}.html" target="_blank" style="color:inherit;text-decoration:none">${f.cwe}</a></span>`);
  if(f.cwe_name) badges.push(`<span class="badge b-gray">${f.cwe_name}</span>`);
  if(f.owasp)    badges.push(`<span class="badge b-blue" title="OWASP Top10"><a href="https://owasp.org/Top10/" target="_blank" style="color:inherit;text-decoration:none">${f.owasp}</a></span>`);
  if(f.kisa_sv_id) badges.push(`<span class="badge b-green" title="KISA SW보안약점"><a href="https://www.kisa.or.kr/" target="_blank" style="color:inherit;text-decoration:none">KISA ${f.kisa_sv_id}</a></span>`);
  (f.isms_p_controls||[]).forEach(c=>
    badges.push(`<span class="badge b-cyan" title="${c.name}"><a href="https://isms.kisa.or.kr/" target="_blank" style="color:inherit;text-decoration:none">ISMS-P ${c.control_id}</a></span>`)
  );
  (f.capec_ids||[]).slice(0,2).forEach(c=>
    badges.push(`<span class="badge b-purple" title="CAPEC 공격 패턴"><a href="https://capec.mitre.org/data/definitions/${c.replace('CAPEC-','')}.html" target="_blank" style="color:inherit;text-decoration:none">${c}</a></span>`)
  );
  (f.attack_ids||[]).slice(0,2).forEach(t=>
    badges.push(`<span class="badge b-red" title="MITRE ATT&CK"><a href="https://attack.mitre.org/techniques/${t.replace('.','/')}/" target="_blank" style="color:inherit;text-decoration:none">ATT&CK ${t}</a></span>`)
  );
  if(f.in_kev)   badges.push(`<span class="badge b-red" title="CISA Known Exploited Vulnerability — 즉시 패치 필요">⚡ CISA KEV</span>`);
  if(f.qrs)      badges.push(`<span class="badge b-yellow" title="Quantum Risk Score">QRS ${f.qrs}</span>`);

  // ISMS-P 테이블
  const ismsRows=(f.isms_p_controls||[]).map(c=>`
    <tr>
      <td><strong>${c.control_id}</strong></td>
      <td>${c.name}</td>
      <td style="color:var(--dim)">${c.category}</td>
      <td style="color:var(--dim);font-size:11px">${c.description}</td>
    </tr>`).join('');

  // 수정 코드 (언어별)
  const lang=(f.language||'python').toLowerCase();
  const cm=f.kisa_countermeasure||{};
  const sc=f.kisa_secure_code||{};
  const cmText=cm[lang]||cm.python||cm.java||Object.values(cm)[0]||f.fix||f.recommendation||'';
  const scText=sc[lang]||sc.python||sc.java||Object.values(sc)[0]||'';

  return `
<div class="fc" id="fc${i}">
  <div class="fc-head" onclick="togCard(${i})">
    <span class="sev ${sev}">${sev}</span>
    <span class="cat-tag" style="background:${catColor[cat]};color:${catText[cat]};border-color:${catBorder[cat]}">${cat}</span>
    <span class="fc-rule">${f.rule_id||f.name||'취약점'}</span>
    <span class="fc-file">${fname}${f.line?':'+f.line:''}</span>
    <span class="fc-chevron">▶</span>
  </div>
  <div class="fc-body">
    <!-- 배지 -->
    <div class="badge-row">${badges.join('')||'<span style="font-size:11px;color:var(--dim)">표준 매핑 정보 없음</span>'}</div>

    <!-- 탭 -->
    <div class="dtabs">
      <div class="dtab on"  onclick="setTab(${i},0)">📋 개요</div>
      <div class="dtab"     onclick="setTab(${i},1)">🔧 수정방법</div>
      <div class="dtab"     onclick="setTab(${i},2)">⚖️ ISMS-P</div>
      <div class="dtab"     onclick="setTab(${i},3)">🔗 참조</div>
    </div>

    <!-- 탭 패널 0: 개요 -->
    <div class="dpanel on" id="tp${i}_0">
      <div class="igrid">
        <div class="icard">
          <div class="ik">파일 경로</div>
          <div class="iv" style="color:var(--dim);font-family:monospace;font-size:11px;word-break:break-all">${f.filepath||'-'}</div>
        </div>
        <div class="icard">
          <div class="ik">라인 번호</div>
          <div class="iv">L${f.line||'-'} <span style="color:var(--dim)">(${f.language||'-'})</span></div>
        </div>
        <div class="icard">
          <div class="ik">QRS 위험 점수</div>
          <div class="iv" style="color:${f.qrs>=80?'var(--red)':f.qrs>=50?'var(--orange)':'var(--yellow)'}">${f.qrs||'-'}/100 <span style="font-size:10px;color:var(--dim)">${f.qrs_grade||''}</span></div>
        </div>
      </div>
      ${f.kisa_description?`
      <div class="desc-box">
        <div class="desc-hd" style="color:var(--orange)">⚠️ 취약점 설명 (KISA ${f.kisa_sv_id||''})</div>
        <div class="desc-tx">${f.kisa_description}</div>
      </div>`:''}
      ${f.kisa_cause?`
      <div class="desc-box">
        <div class="desc-hd" style="color:var(--yellow)">🔍 발생 원인</div>
        <div class="desc-tx">${f.kisa_cause}</div>
      </div>`:''}
      ${f.code_line?`
      <div class="code-box" style="border-color:rgba(255,59,92,.2)">
        <div class="code-hd" style="color:var(--red)">🔴 취약한 코드 (L${f.line})</div>
        <pre style="color:#f87171">${f.code_line}</pre>
      </div>`:''}
      ${f.message||f.kr_description?`
      <div class="desc-box">
        <div class="desc-hd" style="color:var(--blue)">📝 점검 결과</div>
        <div class="desc-tx">${f.message||f.kr_description||''}</div>
      </div>`:''}
    </div>

    <!-- 탭 패널 1: 수정 방법 -->
    <div class="dpanel" id="tp${i}_1">
      ${cmText?`
      <div class="desc-box" style="border-color:rgba(0,255,136,.2)">
        <div class="desc-hd" style="color:var(--green)">🔧 조치 방법 (${lang})</div>
        <div class="desc-tx">${cmText}</div>
      </div>`:''}
      ${scText?`
      <div class="code-box">
        <div class="code-hd">✅ 안전한 코드 예시</div>
        <pre>${scText}</pre>
      </div>`:''}
      ${f.patch_guide&&!cmText?`
      <div class="desc-box" style="border-color:rgba(0,255,136,.2)">
        <div class="desc-hd" style="color:var(--green)">🔧 패치 가이드</div>
        <div class="desc-tx">${f.patch_guide}</div>
      </div>`:''}
      ${!cmText&&!scText&&!f.patch_guide?`<div style="color:var(--dim);font-size:12px;padding:12px 0">수정 가이드 정보 없음</div>`:''}
    </div>

    <!-- 탭 패널 2: ISMS-P -->
    <div class="dpanel" id="tp${i}_2">
      ${ismsRows?`
      <div style="margin-bottom:8px;font-size:11.5px;color:var(--dim)">이 취약점은 ISMS-P 아래 통제 항목에 해당합니다:</div>
      <div style="background:var(--bg4);border-radius:8px;overflow:hidden">
        <table class="isms-table">
          <tr><th>통제ID</th><th>통제명</th><th>영역</th><th>설명</th></tr>
          ${ismsRows}
        </table>
      </div>`:`<div style="color:var(--dim);font-size:12px;padding:12px 0">ISMS-P 매핑 정보 없음</div>`}
    </div>

    <!-- 탭 패널 3: 참조 -->
    <div class="dpanel" id="tp${i}_3">
      <div class="igrid">
        ${f.cwe?`<div class="icard"><div class="ik">CWE</div>
          <div class="iv"><a href="https://cwe.mitre.org/data/definitions/${f.cwe.replace('CWE-','')}.html" target="_blank">${f.cwe} ${f.cwe_name||''}</a></div></div>`:''}
        ${f.owasp?`<div class="icard"><div class="ik">OWASP</div>
          <div class="iv"><a href="https://owasp.org/Top10/" target="_blank">${f.owasp}</a></div></div>`:''}
        ${f.kisa_sv_id?`<div class="icard"><div class="ik">KISA SW보안약점</div>
          <div class="iv"><a href="https://www.kisa.or.kr/" target="_blank">SV ${f.kisa_sv_id} — ${f.kisa_name||''}</a></div></div>`:''}
        ${(f.capec_ids||[]).length?`<div class="icard"><div class="ik">CAPEC 공격 패턴</div>
          <div class="iv">${(f.capec_ids||[]).map(c=>`<a href="https://capec.mitre.org/data/definitions/${c.replace('CAPEC-','')}.html" target="_blank" style="display:block">${c}</a>`).join('')}</div></div>`:''}
        ${(f.attack_ids||[]).length?`<div class="icard"><div class="ik">MITRE ATT&amp;CK</div>
          <div class="iv">${(f.attack_ids||[]).map(t=>`<a href="https://attack.mitre.org/techniques/${t.replace('.','/')}/" target="_blank" style="display:block">${t}</a>`).join('')}</div></div>`:''}
        ${f.cvss_v3?`<div class="icard"><div class="ik">CVSS v3 점수</div>
          <div class="iv" style="color:${f.cvss_v3>=9?'var(--red)':f.cvss_v3>=7?'var(--orange)':'var(--yellow)'}">${f.cvss_v3}</div></div>`:''}
      </div>
      ${f.in_kev?`<div class="desc-box" style="border-color:rgba(255,59,92,.3);margin-top:8px">
        <div class="desc-hd" style="color:var(--red)">⚡ CISA KEV — 실제 악용 취약점</div>
        <div class="desc-tx">이 취약점은 CISA Known Exploited Vulnerabilities Catalog에 등재된 실제 공격에 사용되는 취약점입니다. <strong style="color:var(--red)">즉시 패치</strong>가 필요합니다.</div>
      </div>`:''}
    </div>
  </div>
</div>`;
}

function togCard(i){ document.getElementById('fc'+i).classList.toggle('open'); }
function setF(s){ curFilter=s; renderResults(); }
function setTab(i,t){
  for(let j=0;j<4;j++){
    const p=document.getElementById(`tp${i}_${j}`); if(p) p.className='dpanel'+(j===t?' on':'');
  }
  const tabs=document.querySelectorAll(`#fc${i} .dtab`);
  tabs.forEach((el,j)=>el.classList.toggle('on',j===t));
}

// ── 빠른 조회 ────────────────────────────────────────────────────
async function quick(type){
  const urlMap={cwe:'/api/v1/omnicve/cwe/top25',owasp:'/api/v1/omnicve/owasp/top10',
    kisa:'/api/v1/kisa/guides',pqc:'/api/v1/pqc/migration-guide',
    apt:'/api/v1/apt/profiles',kev:'/api/v1/zeroday/active'};
  document.getElementById('emptyState').style.display='none';
  document.getElementById('results').style.display='block';
  document.getElementById('results').innerHTML='<div style="padding:20px;color:var(--dim);font-size:12px">불러오는 중...</div>';
  const d=await fetch(urlMap[type]).then(r=>r.json()).catch(e=>({error:String(e)}));
  document.getElementById('results').innerHTML=`
    <div style="background:var(--bg3);border:1px solid var(--border);border-radius:10px;padding:18px">
      <div style="font-size:12px;font-weight:700;color:var(--blue);margin-bottom:12px">${urlMap[type]}</div>
      <pre style="font-size:11px;color:#94a3b8;overflow-x:auto;white-space:pre-wrap;line-height:1.7;max-height:65vh">${JSON.stringify(d,null,2)}</pre>
    </div>`;
}

document.addEventListener('DOMContentLoaded',()=>{
  document.getElementById('pathIn').addEventListener('keydown',e=>{ if(e.key==='Enter') startScan(); });
  pollCollect();  // 서버 시작 즉시 수집 상태 폴링
});

async function pollCollect(){
  try{
    const d = await fetch('/api/v1/collect/status').then(r=>r.json());
    const sp = document.getElementById('cb-spinner');

    // KEV
    const kevEl = document.getElementById('cb-kev');
    if(d.last_kev_count>0){
      const recent = (d.kev_recent||[]).slice(0,1)[0];
      const recentStr = recent ? ` · 최신: ${recent.id}` : '';
      kevEl.innerHTML = `<span style="color:var(--green)">⚡ CISA KEV <strong>${d.last_kev_count.toLocaleString()}개</strong>${recentStr}</span>`;
    } else if(d.progress?.find(p=>p.step==='CISA KEV')?.status?.includes('수집 중')) {
      kevEl.innerHTML = '<span style="color:var(--yellow)">⟳ CISA KEV 수집 중...</span>';
    }

    // NVD
    const nvdEl = document.getElementById('cb-nvd');
    if(d.last_nvd_count>0){
      nvdEl.innerHTML = `<span style="color:var(--blue)">📊 NVD <strong>${d.last_nvd_count.toLocaleString()}개</strong></span>`;
    } else if(d.progress?.find(p=>p.step==='NVD CVE')?.status?.includes('수집 중')) {
      nvdEl.innerHTML = '<span style="color:var(--yellow)">⟳ NVD 수집 중...</span>';
    }

    // CIRCL
    const ciEl = document.getElementById('cb-circl');
    if(d.last_circl_count>0){
      ciEl.innerHTML = `<span style="color:var(--purple)">🔵 CIRCL <strong>${d.last_circl_count}개</strong></span>`;
    } else if(d.progress?.find(p=>p.step==='CIRCL VL')?.status?.includes('수집 중')) {
      ciEl.innerHTML = '<span style="color:var(--yellow)">⟳ CIRCL 수집 중...</span>';
    }

    if(d.running){
      if(sp) sp.style.display='inline';
      if(sp) sp.textContent='⟳';
      setTimeout(pollCollect, 1500);  // 수집 중: 1.5초마다 갱신
    } else {
      if(sp) sp.style.display='none';
      setTimeout(pollCollect, 30000); // 완료 후: 30초마다 갱신
    }
  } catch(e){
    setTimeout(pollCollect, 5000);
  }
}

async function manualCollect(){
  await fetch('/api/v1/collect/start', {method:'POST'});
  document.getElementById('cb-kev').innerHTML   = '<span style="color:var(--yellow)">⟳ CISA KEV 수집 중...</span>';
  document.getElementById('cb-nvd').innerHTML   = '<span style="color:var(--yellow)">⟳ NVD 수집 중...</span>';
  document.getElementById('cb-circl').innerHTML = '<span style="color:var(--yellow)">⟳ CIRCL 수집 중...</span>';
  document.getElementById('cb-spinner').style.display='inline';
  setTimeout(pollCollect, 1500);
}
</script>
</body></html>"""
        return _HR3(content=html)

    @app.get("/favicon.ico", include_in_schema=False)
    async def favicon_handler():
        return {"status": "ok"}


    # ── 파일시스템 브라우저 API ─────────────────────────────────────────────────
    @app.get("/api/v1/fs/drives", tags=["FileSystem"])
    async def fs_drives():
        """Windows 드라이브 목록 / Linux 홈 목록"""
        import platform, pathlib, os
        plat   = platform.system()
        drives = []
        if plat == "Windows":
            import string
            for d in string.ascii_uppercase:
                p = pathlib.Path(f"{d}:\\")
                try:
                    if p.exists():
                        drives.append({"path": str(p), "name": f"{d}:", "type": "drive"})
                except Exception:
                    pass
            # 현재 사용자 폴더 맨 앞에 추가
            home = pathlib.Path.home()
            if home.exists():
                drives.insert(0, {"path": str(home), "name": f"👤 내 폴더 ({home.name})", "type": "home"})
        else:
            # Linux/macOS: 홈 폴더부터 시작
            home = pathlib.Path.home()
            if home.exists():
                drives.append({"path": str(home), "name": f"👤 홈 ({home})", "type": "home"})
            for p in sorted(pathlib.Path("/").iterdir()):
                try:
                    if p.is_dir() and p.name not in ("proc","sys","dev","run"):
                        drives.append({"path": str(p), "name": p.name, "type": "dir"})
                except Exception:
                    pass
        return {"drives": drives, "platform": plat}

    @app.post("/api/v1/fs/list", tags=["FileSystem"])
    async def fs_list(request: dict):
        """폴더 내 디렉토리 목록 (Windows/Linux 모두 지원)"""
        import pathlib, platform
        raw_path = request.get("path", "/")
        try:
            # Windows 경로 정규화 (혼합 슬래시 처리)
            if platform.system() == "Windows":
                raw_path = raw_path.replace("/", "\\")
            base = pathlib.Path(raw_path)
            if not base.exists():
                return {"error": f"경로를 찾을 수 없음: {raw_path}", "items": [], "current": raw_path}
            if not base.is_dir():
                return {"error": "폴더가 아닙니다", "items": [], "current": raw_path}
            items = []
            try:
                for p in sorted(base.iterdir()):
                    try:
                        if p.is_dir():
                            items.append({"path": str(p), "name": p.name, "type": "dir"})
                    except (PermissionError, OSError):
                        pass
            except PermissionError:
                return {"error": "접근 권한 없음", "items": [], "current": str(base)}
            # 상위 폴더 (루트이면 None)
            parent = str(base.parent) if str(base.parent) != str(base) else None
            return {"current": str(base), "parent": parent, "items": items, "count": len(items)}
        except Exception as e:
            return _api_error(e, items=[], current=raw_path)


    # ── 통합 스캔+풍부화 API ────────────────────────────────────────────────────
    @app.post("/api/v1/scan/full", tags=["Scanner"])
    async def scan_full_enriched(request: dict = None):
        """스캔 + CVE/CWE/OWASP/ISMS-P/KISA/CAPEC/ATT&CK 전체 풍부화"""
        import pathlib
        request = request or {}
        path     = request.get("path", ".")
        max_files= request.get("max_files", 500)

        if not pathlib.Path(path).exists():
            return {"error": f"경로 없음: {path}"}

        try:
            from scanner.multilang_scanner import MultiLangScanner
            from cve_pipeline.omnicve_fusion import OmniCVEFusion
            from compliance.isms_mapper import VULN_TO_ISMS_MAP, ISMS_P_2023_CONTROLS
            from kisa.kisa_remediation_guide import KISARemediationGuide
            from cve_pipeline.historical_db import HistoricalDatabase
            import tempfile, re

            scan    = MultiLangScanner().scan_directory(path, max_files=max_files)
            fusion  = OmniCVEFusion()
            kisa_g  = KISARemediationGuide()

            enriched = []
            for f in scan.get("findings", []):
                # 기본 enrich (CWE→CAPEC→ATT&CK, QRS, OWASP)
                ef = dict(f)
                # severity 정제: "Severity.CRITICAL" → "CRITICAL"
                sev = str(ef.get("severity","MEDIUM"))
                if "." in sev: sev = sev.split(".")[-1]
                ef["severity"] = sev
                # category 정제
                cat = str(ef.get("category",""))
                if "." in cat: ef["category"] = cat.split(".")[-1]
                try:
                    ef = fusion.enrich_finding(ef)
                    sev2 = str(ef.get("severity","MEDIUM"))
                    if "." in sev2: ef["severity"] = sev2.split(".")[-1]
                except Exception:
                    pass

                cwe_id = ef.get("cwe", "")

                # KISA 매핑
                try:
                    kisa = kisa_g.find_by_rule(f.get("rule_id", ""))
                    if kisa:
                        ef["kisa_sv_id"]     = kisa.get("sv_id", "")
                        ef["kisa_name"]      = kisa.get("name", "")
                        ef["kisa_category"]  = kisa.get("category", "")
                        ef["kisa_risk"]      = kisa.get("risk", "")
                        ef["kisa_ref"]       = kisa.get("kisa_ref", "")
                        ef["kisa_countermeasure"] = kisa.get("countermeasure", {})
                        ef["kisa_secure_code"]    = kisa.get("secure_code", {})
                        ef["kisa_description"]    = kisa.get("description", "")
                        ef["kisa_cause"]          = kisa.get("cause", "")
                except Exception:
                    pass

                # ISMS-P 통제 매핑
                try:
                    matched_isms = []
                    rule_upper = f.get("rule_id", "").upper()
                    for vuln_key, ctrl_ids in VULN_TO_ISMS_MAP.items():
                        if vuln_key.upper() in rule_upper:
                            for ctrl_id in ctrl_ids:
                                ctrl = ISMS_P_2023_CONTROLS.get(ctrl_id, {})
                                if ctrl:
                                    matched_isms.append({
                                        "control_id":   ctrl_id,
                                        "name":         ctrl.get("name", ""),
                                        "category":     ctrl.get("category", ""),
                                        "description":  ctrl.get("description", "")[:80],
                                    })
                    if matched_isms:
                        ef["isms_p_controls"] = matched_isms
                except Exception:
                    pass

                enriched.append(ef)

            # 심각도별 집계
            by_sev = {"CRITICAL":0,"HIGH":0,"MEDIUM":0,"LOW":0}
            for e in enriched:
                s = e.get("severity","MEDIUM")
                by_sev[s] = by_sev.get(s,0) + 1

            return {
                "path":          path,
                "scanned_files": scan.get("scanned_files", 0),
                "total":         len(enriched),
                "by_severity":   by_sev,
                "by_language":   scan.get("by_language", {}),
                "findings":      enriched,
            }
        except Exception as e:
            import traceback
            return _api_error(e)


    # ── 수집 상태 저장소 ────────────────────────────────────────────────────────
    _collect_status = {
        "running":   False,
        "progress":  [],   # [{"step":..,"status":..,"count":..,"time":..}]
        "started_at": None,
        "done":      False,
        "last_kev_count":  0,
        "last_nvd_count":  0,
        "last_circl_count":0,
    }

    # ── 서버 시작 시 자동 수집 ──────────────────────────────────────────────────
    @app.on_event("startup")
    async def auto_collect_on_startup():
        """서버 시작 즉시 백그라운드에서 CVE/KEV 수집"""
        import asyncio
        asyncio.create_task(_run_initial_collect())

    async def _run_initial_collect():
        import asyncio, urllib.request, json as _json
        from datetime import datetime
        _collect_status["running"]   = True
        _collect_status["started_at"]= datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        _collect_status["progress"]  = []
        _collect_status["done"]      = False

        steps = [
            ("CISA KEV",  "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json", "vulnerabilities"),
            ("NVD CVE",   "https://services.nvd.nist.gov/rest/json/cves/2.0?resultsPerPage=1", "totalResults"),
            ("CIRCL VL",  "https://cve.circl.lu/api/last/10", None),
        ]

        for name, url, key in steps:
            entry = {"step": name, "status": "수집 중...", "count": 0, "time": ""}
            _collect_status["progress"].append(entry)
            try:
                req = urllib.request.Request(url, headers={"User-Agent":"NextSAST/7.1.0"})
                t0  = __import__("time").perf_counter()
                with urllib.request.urlopen(req, timeout=20) as r:
                    data = _json.loads(r.read().decode())
                ms = round((__import__("time").perf_counter()-t0)*1000)

                if name == "CISA KEV":
                    cnt = len(data.get("vulnerabilities", []))
                    _collect_status["last_kev_count"] = cnt
                    # 최신 5개 저장
                    recent = sorted(data.get("vulnerabilities",[]),
                                    key=lambda v: v.get("dateAdded",""), reverse=True)[:5]
                    _collect_status["kev_recent"] = [
                        {"id": v["cveID"], "date": v.get("dateAdded",""),
                         "product": v.get("product",""), "vendor": v.get("vendorProject","")}
                        for v in recent
                    ]
                    entry["count"] = cnt
                    entry["status"] = f"✅ {cnt:,}개 수집 완료"
                elif name == "NVD CVE":
                    cnt = data.get("totalResults", 0)
                    _collect_status["last_nvd_count"] = cnt
                    entry["count"] = cnt
                    entry["status"] = f"✅ 총 {cnt:,}개 CVE 확인"
                elif name == "CIRCL VL":
                    cnt = len(data) if isinstance(data, list) else 0
                    _collect_status["last_circl_count"] = cnt
                    entry["count"] = cnt
                    entry["status"] = f"✅ 최신 {cnt}개 수집"
                entry["time"] = f"{ms}ms"
            except Exception as e:
                entry["status"] = f"❌ 오류: {_api_error(e)['error_ref']}"
            await asyncio.sleep(0.1)

        _collect_status["running"] = False
        _collect_status["done"]    = True

    @app.get("/api/v1/collect/status", tags=["Collect"])
    async def collect_status():
        """수집 진행 상황 조회"""
        return _collect_status

    @app.post("/api/v1/collect/start", tags=["Collect"])
    async def collect_start():
        """수동으로 수집 재시작"""
        import asyncio
        if not _collect_status["running"]:
            asyncio.create_task(_run_initial_collect())
        return {"message": "수집 시작됨", "running": True}

    @app.get("/health", tags=["System"])
    async def health_simple():
        """간단 헬스체크 (루트 경로)"""
        import sys
        return {"status":"ok","version":"7.1.0","python":sys.version.split()[0]}

    @app.get("/api/v1/kisa/guides", tags=["KISA"])
    async def kisa_list_guides_v2():
        """KISA SW 보안약점 진단가이드 목록"""
        try:
            from kisa.kisa_remediation_guide import KISARemediationGuide, KISA_VULN_GUIDE
            g = KISARemediationGuide()
            return {**g.stats(), "guides": [
                {"sv_id":k,"name":v["name"],"cwe":v.get("cwe",""),
                 "category":v.get("category",""),"kr_specific":v.get("kr_specific",False)}
                for k,v in KISA_VULN_GUIDE.items()
            ]}
        except Exception as e:
            return _api_error(e)

    @app.get("/api/v1/kisa/guide/{sv_id}", tags=["KISA"])
    async def kisa_guide_detail(sv_id: str):
        """KISA 특정 보안약점 가이드 상세"""
        try:
            from kisa.kisa_remediation_guide import KISARemediationGuide
            g = KISARemediationGuide()
            guide = g.get_guide(sv_id.upper())
            if not guide: return {"error": f"{sv_id} 없음"}
            return {**guide, "isms_controls": g.get_isms_controls(sv_id.upper())}
        except Exception as e:
            return _api_error(e)

    @app.get("/api/v1/kisa/crypto/{algorithm}", tags=["KISA"])
    async def kisa_crypto_check_v2(algorithm: str):
        """KISA 암호 알고리즘 준수 여부"""
        try:
            from kisa.kisa_remediation_guide import KISARemediationGuide
            g = KISARemediationGuide()
            return g.check_crypto_compliance(algorithm)
        except Exception as e:
            return _api_error(e)

    @app.get("/api/v1/supply-chain/stats", tags=["Supply Chain"])
    async def supply_chain_stats_v2():
        """공급망 분석기 통계"""
        try:
            from scanner.supply_chain_analyzer import SupplyChainAnalyzer
            analyzer = SupplyChainAnalyzer()
            return {**analyzer.stats(), "slsa": analyzer.slsa_assessment()}
        except Exception as e:
            return _api_error(e)

    return app


# ── 백그라운드 스캔 실행 ──────────────────────────────────────────────────────

async def _run_sast(job: ScanJob, req: "SastScanRequest", out_dir: Path):
    """비동기 SAST 스캔 실행"""
    job.status = "RUNNING"
    t0 = time.time()
    try:
        import sys as _sys
        _sys.path.insert(0, str(Path(__file__).parent.parent))

        from scanner.hybrid_runner import HybridRunner, collect_files
        from rules.rules_v5 import get_all_rules
        import rules.rule_set as rs

        rs.RULE_SET = get_all_rules()
        runner = HybridRunner(enable_l2=req.enable_l2)

        filepaths = collect_files(req.path)
        raw, _    = runner.scan_files(filepaths)

        SEV_MAP = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
        min_sev  = SEV_MAP.get(req.severity.upper(), 1)
        findings = [f for f in raw
                    if SEV_MAP.get((f.get("severity") or "LOW").upper(), 4) <= min_sev]
        findings = findings[:req.max_findings]

        # 에이전트 실행 (선택)
        if req.enable_agents:
            try:
                from agents.orchestrator import AgentOrchestrator
                from scanner.hybrid_runner import build_content_map
                content_map  = build_content_map(filepaths)
                orch         = AgentOrchestrator()
                agent_report = orch.run_all(
                    findings=findings, scan_path=req.path,
                    content_map=content_map,
                    options={"standard": req.standards, "severity": req.severity},
                )
                findings = (findings + agent_report.get("agent_findings", []))[:req.max_findings]
                job.meta["agent_report"] = agent_report
            except Exception as ae:
                logger.warning("에이전트 오류: %s", ae)

        job.findings   = [f if isinstance(f, dict) else f.to_dict() for f in findings]
        job.exit_code  = 2 if any(
            (f.get("severity") or "").upper() == "CRITICAL" for f in job.findings
        ) else (1 if any(
            (f.get("severity") or "").upper() == "HIGH" for f in job.findings
        ) else 0)

        # HTML 리포트 생성
        try:
            from reports.html_report import generate_html

            elapsed = time.time() - t0
            meta = {
                "project":     req.project,
                "target_path": req.path,
                "scan_id":     job.job_id,
                "scan_time":   datetime.now(timezone.utc).isoformat(),
                "standards":   req.standards,
                "elapsed_sec": round(elapsed, 2),
                "tool_version": "7.1.0",
            }
            stats = {
                "total":       len(job.findings),
                "by_severity": {},
                "risk_score":  0,
            }
            for f in job.findings:
                sev = (f.get("severity") or "LOW").upper()
                stats["by_severity"][sev] = stats["by_severity"].get(sev, 0) + 1

            job.report_html = generate_html(meta, job.findings, stats)
        except Exception as re:
            logger.warning("HTML 리포트 생성 오류: %s", re)

        job.status = "DONE"
        logger.info("SAST 완료: %s — %d건 / %.1fs",
                    job.job_id, len(job.findings), time.time() - t0)

    except Exception as e:
        job.status    = "ERROR"
        job.error     = str(e)
        job.exit_code = 9
        logger.error("SAST 오류 [%s]: %s", job.job_id, e)

    job.finished_at = datetime.now(timezone.utc).isoformat()


async def _run_sca(job: ScanJob, req: "ScaScanRequest", db_path: str):
    """비동기 SCA 스캔 실행"""
    job.status = "RUNNING"
    try:
        db = None
        if db_path and Path(db_path).exists():
            try:
                from cve_pipeline.cve_db import CVEDatabase
                db = CVEDatabase(db_path)
            except Exception:
                pass

        from sca.sca_scanner import SCAScanner
        scanner = SCAScanner(db=db, prefer_tool=req.tool)

        if req.image:
            result = scanner.scan_image(req.image)
        else:
            result = scanner.scan(req.path)

        if db:
            db.close()

        job.findings  = [
            {
                "cve_id":    f.cve_id,
                "package":   f.component.name,
                "version":   f.component.version,
                "ecosystem": f.component.ecosystem,
                "severity":  f.severity,
                "cvss":      f.cvss,
                "epss":      f.epss,
                "risk_score":f.risk_score,
                "is_kev":    f.is_kev,
                "fixed_version": f.fixed_version,
            }
            for f in result.findings
        ]
        job.exit_code  = result.exit_code()
        job.meta["sca_summary"] = result.summary()
        job.status     = "DONE"
        logger.info("SCA 완료: %s — %d건", job.job_id, len(job.findings))

    except Exception as e:
        job.status    = "ERROR"
        job.error     = str(e)
        job.exit_code = 9
        logger.error("SCA 오류 [%s]: %s", job.job_id, e)

    job.finished_at = datetime.now(timezone.utc).isoformat()


# ── CLI 실행기 ────────────────────────────────────────────────────────────────

def run_server(
    host:       str  = "0.0.0.0",
    port:       int  = 8000,
    db_path:    str  = "",
    output_dir: str  = "./nextsast-api-results",
    debug:      bool = False,
    workers:    int  = 1,
):
    """
    API 서버 실행

    사용 예:
        python -m api.api_server
        python -m api.api_server --port 9000 --db ./data/nextsast_cve.db
    """
    if not FASTAPI_AVAILABLE:
        print("FastAPI 미설치. 다음 명령으로 설치하세요:")
        print("  pip install fastapi uvicorn --break-system-packages")
        return 1

    try:
        import uvicorn
    except ImportError:
        print("uvicorn 미설치. 다음 명령으로 설치하세요:")
        print("  pip install uvicorn --break-system-packages")
        return 1

    app = create_app(db_path=db_path, output_dir=output_dir, debug=debug)

    print("\n  🚀  NextSAST v7.1 API 서버 시작")
    print(f"  주소     : http://{host}:{port}")
    print(f"  Swagger  : http://{host}:{port}/docs")
    print(f"  ReDoc    : http://{host}:{port}/redoc")
    print(f"  CVE DB   : {db_path or '(미연결)'}")
    print("  API 키   : 환경변수 NEXTSAST_API_KEY 설정 필요\n")

    uvicorn.run(app, host=host, port=port, log_level="debug" if debug else "info",
                workers=workers)
    return 0


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description="NextSAST v7.1 API 서버")
    parser.add_argument("--host",       default="0.0.0.0")
    parser.add_argument("--port",       type=int, default=8000)
    parser.add_argument("--db",         default="", dest="db_path")
    parser.add_argument("--output-dir", default="./nextsast-api-results",
                        dest="output_dir")
    parser.add_argument("--debug",      action="store_true")
    parser.add_argument("--workers",    type=int, default=1)
    a = parser.parse_args()
    exit(run_server(a.host, a.port, a.db_path, a.output_dir, a.debug, a.workers))

# uvicorn api.api_server:app 직접 실행 지원
app = create_app()

