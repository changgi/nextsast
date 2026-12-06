# NextSAST v5.0 — REST API 레퍼런스

## 기본 정보

| 항목 | 값 |
|------|---|
| 기본 URL | `http://localhost:8000` |
| 인증 방식 | API Key (`X-API-Key` 헤더) |
| 응답 형식 | JSON (`application/json`) |
| API 버전 | v1 |

### 인증 예시

```bash
curl -H "X-API-Key: your-api-key" http://localhost:8000/health
```

---

## 엔드포인트 목록

### 1. `GET /health`
서버 상태 확인 (인증 불필요)

**응답**
```json
{
  "status": "ok",
  "version": "5.0.0",
  "timestamp": "2025-03-14T09:00:00Z"
}
```

---

### 2. `POST /scan`
소스 코드 SAST 스캔 실행

**요청 본문**
```json
{
  "path":           "/workspace/myapp",
  "severity":       "HIGH",
  "enable_agents":  true,
  "output_format":  ["json", "sarif"]
}
```

**응답**
```json
{
  "scan_id":   "scan-20250314-001",
  "status":    "completed",
  "findings":  [...],
  "summary":   {
    "total":    42,
    "critical": 3,
    "high":     12,
    "medium":   18,
    "low":       9
  },
  "exit_code": 2
}
```

---

### 3. `GET /scan/{scan_id}`
스캔 결과 조회

**경로 파라미터**
- `scan_id` (string): 스캔 ID

**응답** → `/scan` POST 응답과 동일 구조

---

### 4. `POST /scan/iac`
IaC 파일 보안 스캔

**요청 본문**
```json
{
  "path":     "/infra",
  "severity": "MEDIUM",
  "iac_type": ["dockerfile", "kubernetes", "terraform"]
}
```

**응답**
```json
{
  "findings": [...],
  "summary": {
    "total":       15,
    "by_severity": {"CRITICAL": 2, "HIGH": 5, "MEDIUM": 8},
    "by_iac_type": {"dockerfile": 6, "kubernetes": 5, "terraform": 4}
  }
}
```

---

### 5. `POST /scan/reliability`
신뢰성 분석 실행

**요청 본문**
```json
{
  "path":    "/workspace/myapp",
  "project": "myapp-v2"
}
```

**응답**
```json
{
  "reliability_score": 78.5,
  "reliability_grade": "C",
  "dora_metrics": {
    "deployment_frequency":  "weekly",
    "lead_time_for_changes": "days",
    "change_failure_rate":   "medium",
    "time_to_restore":       "hours"
  },
  "antipatterns": [...],
  "top_recommendations": [...]
}
```

---

### 6. `POST /aibom`
AI/ML BOM 생성

**요청 본문**
```json
{
  "path":          "/workspace/ml-project",
  "project":       "fraud-detection-v3",
  "approved_list": ["openai", "torch", "scikit-learn"]
}
```

**응답**
```json
{
  "bom": {...},
  "shadow_findings": [...],
  "risk_summary": {
    "total_ai_components":    12,
    "shadow_ai_count":         3,
    "high_risk_models":        1,
    "license_violations":      2
  }
}
```

---

### 7. `POST /cve/search`
CVE 검색

**요청 본문**
```json
{
  "severity":  "CRITICAL",
  "is_kev":    true,
  "epss_min":  0.5,
  "limit":     20
}
```

**응답**
```json
{
  "results": [
    {
      "cve_id":           "CVE-2024-12345",
      "cvss_v3_severity": "CRITICAL",
      "cvss_v3_score":    9.8,
      "epss_score":       0.91,
      "is_kev":           true,
      "risk_tier":        "IMMINENT"
    }
  ],
  "total": 42
}
```

---

### 8. `GET /cve/{cve_id}`
단일 CVE 상세 조회

**경로 파라미터**
- `cve_id` (string): CVE 식별자 (예: `CVE-2024-12345`)

**응답**
```json
{
  "cve_id":           "CVE-2024-12345",
  "description_en":   "Remote Code Execution in...",
  "cvss_v3_score":    9.8,
  "cvss_v3_severity": "CRITICAL",
  "epss_score":       0.91,
  "is_kev":           true,
  "risk_tier":        "IMMINENT",
  "risk_score":       95.3
}
```

---

### 9. `POST /compliance/analyze`
ISMS-P 컴플라이언스 분석

**요청 본문**
```json
{
  "scan_id":     "scan-20250314-001",
  "findings":    [...],
  "alert_level": "경계"
}
```

**응답**
```json
{
  "scan_id":       "scan-20250314-001",
  "overall_score": 87.5,
  "alert_penalty": 2.4,
  "compliant":     10,
  "non_compliant":  1,
  "partial":         1,
  "total_controls": 12,
  "gap_items":      [...],
  "controls":       [...]
}
```

---

### 10. `POST /vex/set`
VEX 상태 설정

**요청 본문**
```json
{
  "cve_id":        "CVE-2024-12345",
  "project_id":    "myapp-prod",
  "state":         "not_affected",
  "justification": "component_not_present",
  "detail":        "해당 컴포넌트를 사용하지 않음",
  "analyst_id":    "kim.analyst"
}
```

**VEX 상태 값**
- `exploitable` — 공격 가능
- `not_affected` — 영향 없음 (justification 필수)
- `in_triage` — 분석 중
- `resolved` — 해결됨

---

### 11. `GET /sbom/{project_id}`
프로젝트 SBOM 조회

**응답**: CycloneDX v1.6 JSON BOM

---

### 12. `GET /stats`
전체 CVE DB 통계

**응답**
```json
{
  "total_cve":      58432,
  "total_kev":       1203,
  "critical_count": 12847,
  "high_count":     23651,
  "imminent":         847,
  "high_priority":   3241,
  "last_syncs": {
    "NVD": "2025-03-14T06:00:00Z",
    "KEV": "2025-03-14T06:05:00Z",
    "EPSS": "2025-03-14T06:10:00Z"
  }
}
```

---

## 오류 응답 형식

```json
{
  "error":   "scan_failed",
  "message": "스캔 대상 경로를 찾을 수 없습니다: /nonexistent",
  "code":    404
}
```

### HTTP 상태 코드

| 코드 | 설명 |
|------|------|
| 200 | 성공 |
| 400 | 잘못된 요청 파라미터 |
| 401 | 인증 실패 (API Key 오류) |
| 404 | 리소스 없음 |
| 422 | 유효성 검사 실패 |
| 500 | 서버 내부 오류 |

---

## API 서버 실행

```bash
# 기본 실행
python main.py api --port 8000 --host 0.0.0.0

# 환경 변수로 API 키 설정
NEXTSAST_API_KEY=my-secure-key python main.py api

# Docker Compose
docker compose up nextsast-api
```
