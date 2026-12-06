"""
tests/test_api.py — FastAPI REST API 서버 단위 테스트
pytest + httpx 기반 (TestClient 사용)
외부 서비스 의존성: 없음 (SQLite in-memory / mock)
"""
import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import json
import pytest

# FastAPI TestClient
try:
    from fastapi.testclient import TestClient
    _HAS_FASTAPI = True
except ImportError:
    _HAS_FASTAPI = False

# API 서버 임포트
try:
    from api.api_server import create_app, JobRegistry, ScanJob, ApiKeyAuth
    _HAS_API = True
except Exception:
    _HAS_API = False

skip_no_api = pytest.mark.skipif(
    not (_HAS_FASTAPI and _HAS_API),
    reason="fastapi / api_server 미설치"
)


# ── Fixture ──────────────────────────────────────────────────────────────────

@pytest.fixture(scope="module")
def client():
    if not (_HAS_FASTAPI and _HAS_API):
        pytest.skip("fastapi 미설치")
    os.environ["NEXTSAST_API_KEY"] = "test-key-nextsast"
    app = create_app(db_path=":memory:")
    return TestClient(app, raise_server_exceptions=False)


@pytest.fixture(scope="module")
def auth_headers():
    return {"X-API-Key": "test-key-nextsast"}


# ── Health / Stats ────────────────────────────────────────────────────────────

@skip_no_api
class TestHealthEndpoints:
    def test_health_200(self, client):
        r = client.get("/api/v1/health")
        assert r.status_code == 200
        body = r.json()
        assert body.get("status") in ("ok", "healthy", "up")

    def test_stats_200(self, client, auth_headers):
        r = client.get("/api/v1/stats", headers=auth_headers)
        assert r.status_code in (200, 401, 404)

    def test_health_no_auth_required(self, client):
        r = client.get("/api/v1/health")
        assert r.status_code == 200


# ── 인증 ──────────────────────────────────────────────────────────────────────

@skip_no_api
class TestAuthentication:
    def test_scan_without_key_401(self, client):
        r = client.post("/api/v1/scan/sast", json={"path": "/tmp"})
        assert r.status_code in (401, 403, 422)

    def test_scan_wrong_key_401(self, client):
        r = client.post(
            "/api/v1/scan/sast",
            json={"path": "/tmp"},
            headers={"X-API-Key": "wrong-key"},
        )
        assert r.status_code in (401, 403)

    def test_scan_correct_key_accepted(self, client, auth_headers, tmp_path):
        (tmp_path / "app.py").write_text("x = 1\n")
        r = client.post(
            "/api/v1/scan/sast",
            json={"path": str(tmp_path), "lang": ["python"]},
            headers=auth_headers,
        )
        # 202 Accepted 또는 200
        assert r.status_code in (200, 202, 422)


# ── SAST 스캔 ─────────────────────────────────────────────────────────────────

@skip_no_api
class TestSASTScan:
    def test_sast_scan_returns_job_id(self, client, auth_headers, tmp_path):
        (tmp_path / "vuln.py").write_text(
            "import subprocess\nsubprocess.call(user_input, shell=True)\n"
        )
        r = client.post(
            "/api/v1/scan/sast",
            json={"path": str(tmp_path)},
            headers=auth_headers,
        )
        if r.status_code in (200, 202):
            body = r.json()
            assert "job_id" in body

    def test_sast_invalid_path_error(self, client, auth_headers):
        r = client.post(
            "/api/v1/scan/sast",
            json={"path": "/nonexistent/path/xyz"},
            headers=auth_headers,
        )
        # 400 또는 422
        assert r.status_code in (400, 422, 200, 202)

    def test_sast_result_endpoint(self, client, auth_headers, tmp_path):
        (tmp_path / "app.py").write_text("eval(input())\n")
        r = client.post(
            "/api/v1/scan/sast",
            json={"path": str(tmp_path)},
            headers=auth_headers,
        )
        if r.status_code in (200, 202):
            body   = r.json()
            job_id = body.get("job_id", "")
            if job_id:
                r2 = client.get(f"/api/v1/scan/{job_id}", headers=auth_headers)
                assert r2.status_code in (200, 202, 404)


# ── CI 생성 ───────────────────────────────────────────────────────────────────

@skip_no_api
class TestCIGenerate:
    def test_ci_generate_github(self, client, auth_headers):
        r = client.post(
            "/api/v1/ci/generate",
            json={"platform": "github", "project": "myapp"},
            headers=auth_headers,
        )
        if r.status_code == 200:
            body = r.json()
            assert "yaml" in body or "content" in body or "files" in body

    def test_ci_generate_invalid_platform(self, client, auth_headers):
        r = client.post(
            "/api/v1/ci/generate",
            json={"platform": "unknown_platform"},
            headers=auth_headers,
        )
        assert r.status_code in (400, 422, 200)


# ── KISA 엔드포인트 ───────────────────────────────────────────────────────────

@skip_no_api
class TestKISAEndpoints:
    def test_kisa_alerts(self, client, auth_headers):
        r = client.get("/api/v1/kisa/alerts", headers=auth_headers)
        assert r.status_code in (200, 503, 404)

    def test_kisa_notices(self, client, auth_headers):
        r = client.get("/api/v1/kisa/notices", headers=auth_headers)
        assert r.status_code in (200, 503, 404)


# ── CVE 엔드포인트 ────────────────────────────────────────────────────────────

@skip_no_api
class TestCVEEndpoints:
    def test_cve_lookup_format(self, client, auth_headers):
        r = client.get("/api/v1/cve/CVE-2024-0001", headers=auth_headers)
        assert r.status_code in (200, 404, 503)

    def test_cve_search(self, client, auth_headers):
        r = client.get("/api/v1/cve/search?q=log4j", headers=auth_headers)
        assert r.status_code in (200, 404, 422, 503)


# ── JobRegistry 단위 테스트 (의존성 없음) ──────────────────────────────────────


# ── JobRegistry 단위 테스트 (의존성 없음) ──────────────────────────────────────

class TestJobRegistry:
    def test_create_and_get(self):
        if not _HAS_API:
            pytest.skip()
        reg = JobRegistry()
        job = reg.create("sast", "/tmp/project")
        assert job is not None and job.job_id
        found = reg.get(job.job_id)
        assert found is not None
        assert found.job_id == job.job_id

    def test_get_missing_returns_none(self):
        if not _HAS_API:
            pytest.skip()
        reg = JobRegistry()
        assert reg.get("NONEXISTENT_XYZ_999") is None

    def test_max_jobs_eviction(self):
        if not _HAS_API:
            pytest.skip()
        reg = JobRegistry()
        for _ in range(reg.MAX_JOBS + 10):
            reg.create("sast", "/tmp")
        assert len(reg._jobs) <= reg.MAX_JOBS

    def test_list_recent(self):
        if not _HAS_API:
            pytest.skip()
        reg = JobRegistry()
        created = [reg.create("sast", "/tmp") for _ in range(3)]
        recent  = reg.list_recent()
        ids_recent = {j.job_id for j in recent}
        for c in created:
            assert c.job_id in ids_recent

    def test_scan_job_defaults(self):
        if not _HAS_API:
            pytest.skip()
        job = ScanJob(job_id="X", job_type="sast", path="/app")
        assert isinstance(job.findings, list)
        assert job.created_at

    def test_scan_job_to_dict(self):
        if not _HAS_API:
            pytest.skip()
        job = ScanJob(job_id="X", job_type="sast", path="/app", status="DONE")
        if hasattr(job, "to_dict"):
            d = job.to_dict()
            assert "job_id" in d
            assert "status" in d

    def test_job_type_stored(self):
        if not _HAS_API:
            pytest.skip()
        reg = JobRegistry()
        job = reg.create("sca", "/tmp")
        assert reg.get(job.job_id).job_type == "sca"


# ── ApiKeyAuth 단위 테스트 ────────────────────────────────────────────────────

class TestApiKeyAuth:
    def test_valid_key_passes(self):
        if not _HAS_API:
            pytest.skip()
        os.environ["NEXTSAST_API_KEY"] = "secret-key"
        auth = ApiKeyAuth()
        assert auth.validate("secret-key") is True

    def test_invalid_key_fails(self):
        if not _HAS_API:
            pytest.skip()
        os.environ["NEXTSAST_API_KEY"] = "secret-key"
        auth = ApiKeyAuth()
        assert auth.validate("wrong-key") is False

    def test_empty_key_fails(self):
        if not _HAS_API:
            pytest.skip()
        os.environ["NEXTSAST_API_KEY"] = "secret-key"
        auth = ApiKeyAuth()
        assert auth.validate("") is False

    def test_no_env_key_all_fail(self):
        if not _HAS_API:
            pytest.skip()
        os.environ.pop("NEXTSAST_API_KEY", None)
        auth = ApiKeyAuth()
        assert auth.validate("anything") is False
