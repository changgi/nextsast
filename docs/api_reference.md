# NextSAST v5.0 — REST API 레퍼런스

## 기본 정보

| 항목 | 값 |
|------|---|
| 기본 URL | `http://localhost:8000` |
| 인증 방식 | API Key (`X-API-Key` 헤더) |
| 응답 형식 | JSON (`application/json`) |
| API 버전 | v1 |

### 인증

모든 엔드포인트(헬스체크 제외)에 API 키 헤더 필요:

```http
X-API-Key: your-api-key-here
```

환경변수 `NEXTSAST_API_KEY`로 설정합니다.

---

## 엔드포인트 목록

### 시스템

#### `GET /health`
서버 상태 확인 (인증 불필요)

**응답:**
```json
{
  "status": "healthy",
  "version": "5.0.0",
  "uptime_seconds": 1234
}
```

---

#### `GET /version`
버전 정보

**응답:**
```json
{
  "version": "5.0.0",
  "agents": 8,
  "rules": 213,
  "supported_languages": ["python", "javascript", "java", "go", "csharp"]
}
```

---

### SAST 스캔

#### `POST /scan`
소스 코드 SAST 스캔

**요청 바디:**
```json
{
  "code": "import os\nos.system(input())",
  "language": "python",
  "filename": "app.py",
  "severity_min": "HIGH",
  "enable_agents": true
}
```

| 파라미터 | 타입 | 필수 | 설명 |
|---------|------|------|------|
| `code` | string | ✅ | 스캔할 소스 코드 |
| `language` | string | ✅ | 언어 (python/javascript/java/go/csharp) |
| `filename` | string | ❌ | 파일명 (규칙 매핑에 활용) |
| `severity_min` | string | ❌ | 최소 심각도 (CRITICAL/HIGH/MEDIUM/LOW) |
| `enable_agents` | boolean | ❌ | AI 에이전트 활성화 (기본: false) |

**응답:**
```json
{
  "scan_id": "scan-abc123",
  "total_findings": 2,
  "findings": [
    {
      "rule_id": "KR-GOV-KISA-1-02-CODE-001",
      "severity": "CRITICAL",
      "message": "운영체제 명령어 삽입 (Command Injection)",
      "filepath": "app.py",
      "line": 2,
      "kisa_code": "CWE-78",
      "owasp_2025": "A03",
      "cvss_base": 9.8,
      "fix_guide": "subprocess.run([cmd], shell=False) 사용 권장"
    }
  ],
  "stats": {
    "critical": 1,
    "high": 0,
    "medium": 1,
    "low": 0,
    "scan_time_ms": 45
  }
}
```

---

#### `GET /scan/{scan_id}`
이전 스캔 결과 조회

**경로 파라미터:** `scan_id` — 스캔 ID

**응답:** `/scan` POST 응답과 동일

---

### CVE 관리

#### `GET /cve/{cve_id}`
CVE 상세 조회

**경로 파라미터:** `cve_id` — CVE ID (예: `CVE-2024-12345`)

**응답:**
```json
{
  "cve_id": "CVE-2024-12345",
  "cvss_v3_score": 9.8,
  "cvss_v3_severity": "CRITICAL",
  "epss_score": 0.91,
  "is_kev": true,
  "risk_tier": "IMMINENT",
  "kr_risk_score": 58.2,
  "description_en": "..."
}
```

---

#### `GET /cve/search`
CVE 검색

**쿼리 파라미터:**

| 파라미터 | 타입 | 설명 |
|---------|------|------|
| `severity` | string | CRITICAL/HIGH/MEDIUM/LOW |
| `is_kev` | boolean | KEV 목록 여부 |
| `epss_min` | float | 최소 EPSS 점수 (0.0~1.0) |
| `risk_tier` | string | IMMINENT/HIGH/MONITOR/DEFER |
| `limit` | integer | 결과 수 (기본: 20, 최대: 100) |

**응답:**
```json
{
  "total": 42,
  "results": [...]
}
```

---

### IaC 스캔

#### `POST /scan/iac`
IaC 파일 보안 스캔

**요청 바디:**
```json
{
  "content": "FROM ubuntu:latest\nUSER root\n...",
  "filename": "Dockerfile",
  "iac_type": "dockerfile"
}
```

| 파라미터 | 타입 | 설명 |
|---------|------|------|
| `content` | string | IaC 파일 내용 |
| `filename` | string | 파일명 (자동 형식 감지에 사용) |
| `iac_type` | string | dockerfile/kubernetes/terraform/cloudformation/ansible |

**응답:**
```json
{
  "total_findings": 3,
  "findings": [...],
  "summary": {
    "total": 3,
    "by_severity": {"CRITICAL": 1, "HIGH": 2},
    "by_iac_type": {"dockerfile": 3}
  }
}
```

---

### SBOM / AIBOM

#### `POST /sbom/generate`
CycloneDX SBOM 생성

**요청 바디:**
```json
{
  "project": "my-app",
  "version": "1.0.0",
  "components": [
    {"name": "django", "version": "4.2.0", "purl": "pkg:pypi/django@4.2.0"}
  ],
  "findings": [...]
}
```

**응답:** CycloneDX v1.6 BOM JSON

---

#### `POST /aibom/analyze`
AI 라이브러리 BOM 분석

**요청 바디:**
```json
{
  "requirements": "openai==1.0.0\ntorch==2.0.0\n...",
  "project": "ml-app",
  "approved_list": ["openai", "torch"]
}
```

**응답:**
```json
{
  "total_components": 5,
  "shadow_findings": 1,
  "risk_summary": {
    "approved": 2,
    "unapproved": 1,
    "unknown": 2
  }
}
```

---

### ISMS-P 컴플라이언스

#### `POST /compliance/isms`
ISMS-P 컴플라이언스 분석

**요청 바디:**
```json
{
  "findings": [...],
  "scan_id": "scan-abc123",
  "alert_level": "경계"
}
```

**응답:**
```json
{
  "scan_id": "scan-abc123",
  "overall_score": 87.5,
  "alert_level": "경계",
  "alert_penalty": 3.2,
  "summary": {
    "total_controls": 12,
    "compliant": 9,
    "partial": 2,
    "non_compliant": 1
  },
  "gap_items": ["2.10.1 소프트웨어 개발보안 (미준수, 점수 20)"],
  "priority_actions": [...]
}
```

---

## 오류 응답

모든 오류는 RFC 7807 형식으로 반환됩니다:

```json
{
  "error": "invalid_request",
  "message": "code 필드가 비어 있습니다",
  "status": 400
}
```

| HTTP 코드 | 의미 |
|-----------|------|
| 400 | 잘못된 요청 파라미터 |
| 401 | 인증 실패 (API 키 없음/잘못됨) |
| 404 | 리소스 없음 |
| 422 | 유효성 검사 실패 |
| 429 | 요청 초과 |
| 500 | 서버 내부 오류 |

---

## Python 클라이언트 예시

```python
import requests

BASE_URL = "http://localhost:8000"
API_KEY  = "your-api-key"

headers = {"X-API-Key": API_KEY, "Content-Type": "application/json"}

# SAST 스캔
resp = requests.post(f"{BASE_URL}/scan", headers=headers, json={
    "code": open("app.py").read(),
    "language": "python",
    "severity_min": "HIGH",
})
result = resp.json()
print(f"취약점 {result['total_findings']}개 발견")

# CVE 조회
cve = requests.get(f"{BASE_URL}/cve/CVE-2024-12345", headers=headers).json()
print(f"CVE 심각도: {cve['cvss_v3_severity']}, EPSS: {cve['epss_score']}")
```

---

*API 레퍼런스 v5.0.0 | 최종 수정: 2026-03*
