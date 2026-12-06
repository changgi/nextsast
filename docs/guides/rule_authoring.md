# NextSAST v5.0 — 커스텀 룰 작성 가이드

## 룰 구조

```python
{
    # ── 식별 정보 ────────────────────────────────────────────────
    "id":          "KR-GOV-KISA-1-01-CODE-001",  # 고유 ID
    "message":     "SQL Injection: 사용자 입력이 쿼리에 직접 삽입됩니다",
    "severity":    "CRITICAL",   # CRITICAL / HIGH / MEDIUM / LOW / INFO
    "confidence":  "HIGH",       # HIGH / MEDIUM / LOW
    "engine_tier": "L1",         # L1 (패턴) / L2 (AI 에이전트)

    # ── 대상 언어 ────────────────────────────────────────────────
    "languages": ["python", "javascript", "java"],

    # ── 메타데이터 ────────────────────────────────────────────────
    "metadata": {
        "kisa_code":      "CWE-89",
        "kisa_category":  "입력데이터 검증 및 표현",
        "owasp_2025":     "A03:2025",
        "owasp_ai":       "",            # OWASP AI Top 10 (해당 시)
        "cwe_ids":        ["CWE-89"],
        "isms_p_control": "2.10.1",
        "cvss_base":      9.8,
        "fix_guide":      "Prepared Statement 또는 ORM 사용",
        "references": [
            "https://owasp.org/www-community/attacks/SQL_Injection",
            "https://cwe.mitre.org/data/definitions/89.html",
        ],
    },

    # ── L1 엔진 패턴 ─────────────────────────────────────────────
    "patterns": [
        r"execute\s*\(\s*['\"].*\+",          # 문자열 연결 쿼리
        r"cursor\.execute\s*\([^,)]*%s[^,)]*\)",
        r"db\.query\s*\(\s*f['\"]",            # f-string 쿼리
    ],

    # ── L2 오염 분석 ─────────────────────────────────────────────
    "taint_sources": ["request.args", "request.form", "request.json"],
    "taint_sinks":   ["cursor.execute", "db.query", "session.execute"],
}
```

---

## ID 명명 규칙

```
KR-GOV-{기관}-{카테고리}-{번호}-CODE-{순번}

예시:
KR-GOV-KISA-1-01-CODE-001   ← KISA 입력 검증 #1
KR-GOV-KISA-AI-01-CODE-001  ← KISA AI 특화 #1
KR-CUSTOM-MYORG-1-01        ← 사용자 정의
```

---

## 심각도 기준

| 심각도 | CVSS 범위 | 설명 |
|--------|-----------|------|
| CRITICAL | 9.0 – 10.0 | 즉시 조치 필요 (RCE, SQLi, Auth Bypass) |
| HIGH | 7.0 – 8.9 | 24~72시간 내 조치 |
| MEDIUM | 4.0 – 6.9 | 다음 스프린트 내 조치 |
| LOW | 0.1 – 3.9 | 계획 조치 |
| INFO | 0.0 | 정보성, 모범 사례 위반 |

---

## 커스텀 룰 추가 방법

### 1. `rules/rules_v5_extended.py`에 추가

```python
# rules/rules_v5_extended.py
EXTENDED_RULES = [
    # ... 기존 룰 ...
    {
        "id":          "KR-CUSTOM-ORG-1-01-CODE-001",
        "message":     "내부 정책: 평문 HTTP 사용 금지",
        "severity":    "HIGH",
        "confidence":  "HIGH",
        "engine_tier": "L1",
        "languages":   ["python"],
        "metadata": {
            "kisa_code":      "CWE-319",
            "kisa_category":  "보안 전송 계층",
            "owasp_2025":     "A02:2025",
            "cwe_ids":        ["CWE-319"],
            "isms_p_control": "2.7.3",
            "cvss_base":      7.5,
            "fix_guide":      "HTTPS 사용",
        },
        "patterns": [
            r"http://(?!localhost|127\.0\.0\.1)",
            r"requests\.get\s*\(\s*['\"]http://",
        ],
        "taint_sources": [],
        "taint_sinks":   [],
    },
]
```

### 2. `rules/rule_set.py`에 추가

대규모 룰셋 확장 시 `rule_set.py`에 추가합니다.

---

## IaC 룰 추가

```python
# iac_rules/iac_scanner.py → IAC_RULES 딕셔너리에 추가

"custom-terraform-001": {
    "name":     "Terraform S3 퍼블릭 ACL 금지",
    "severity": "HIGH",
    "message":  "S3 버킷에 퍼블릭 ACL이 설정되어 있습니다",
    "patterns": [r'acl\s*=\s*"public-read"'],
    "iac_type": "terraform",
    "fix_guide":"acl = \"private\" 또는 버킷 정책 사용",
    "cwe":      "CWE-732",
    "owasp":    "A01:2025",
},
```

---

## 룰 테스트

```python
# tests/에 테스트 추가
def test_my_custom_rule(tmp_path, scan_python):
    # 취약한 코드
    code = tmp_path / "app.py"
    code.write_text('requests.get("http://example.com/api")')
    
    findings, _ = scan_python([str(code)])
    
    # 탐지 확인
    rule_ids = [f["rule_id"] for f in findings]
    assert "KR-CUSTOM-ORG-1-01-CODE-001" in rule_ids
```

---

## 룰 내보내기

```bash
# 전체 룰셋 내보내기
python scripts/export_rules.py --format all --output-dir ./exports

# 특정 심각도만
python scripts/export_rules.py --format csv --severity CRITICAL
```
