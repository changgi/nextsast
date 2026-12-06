# NextSAST v5.0 — 보안 룰 작성 가이드

## 개요

NextSAST v5.0 보안 룰은 `rules/rules_v5.py`에 `List[Dict]` 형식으로 정의됩니다.  
이 가이드에서는 새로운 룰을 추가하는 방법과 모범 사례를 설명합니다.

---

## 1. 룰 구조

```python
{
    # ── 식별자 ────────────────────────────────────────────────────────
    "id":           "KR-GOV-KISA-1-01-CODE-001",   # 필수: 고유 룰 ID
    "message":      "SQL Injection 취약점 탐지",     # 필수: 탐지 메시지
    "severity":     "CRITICAL",                     # 필수: CRITICAL/HIGH/MEDIUM/LOW/INFO
    "confidence":   "HIGH",                         # 필수: HIGH/MEDIUM/LOW

    # ── 엔진 설정 ──────────────────────────────────────────────────────
    "engine_tier":  "L1",                           # L1(패턴) 또는 L2(AI)
    "languages":    ["python", "java"],             # 대상 언어 목록

    # ── 패턴 정의 ──────────────────────────────────────────────────────
    "patterns": [
        r'execute\(["\']?\s*["\']?\s*\+',          # regex 패턴
        r'\.query\([^?][^"\']*\+',
    ],

    # ── Taint 분석 (L2 전용) ──────────────────────────────────────────
    "taint_sources": ["request.GET", "request.POST", "input()", "sys.argv"],
    "taint_sinks":   ["execute(", "cursor.execute(", "db.query("],

    # ── 메타데이터 ─────────────────────────────────────────────────────
    "metadata": {
        "kisa_code":      "CWE-89",               # KISA 분류 코드
        "kisa_category":  "입력데이터 검증 및 표현",  # KISA 카테고리
        "owasp_2025":     "A03",                   # OWASP Top 10 2025
        "owasp_ai":       "",                      # OWASP AI Top 10 (선택)
        "cwe_ids":        ["CWE-89"],              # CWE 목록
        "isms_p_control": "2.10.1",               # ISMS-P 통제항목
        "cvss_base":      9.8,                    # CVSS 3.1 기본 점수
        "fix_guide":      "Prepared Statement 사용",
        "references":     ["https://cwe.mitre.org/data/definitions/89.html"],
    },
}
```

---

## 2. 룰 ID 명명 규칙

```
KR-GOV-KISA-{카테고리}-{번호}-CODE-{순번}
             │           │          │
             │           │          └─ 3자리 순번 (001~999)
             │           └─ 카테고리 내 룰 번호 (01~99)
             └─ KISA 47개 유형 카테고리 (1~47)
```

### 카테고리별 예시

| 카테고리 | 설명 | 예시 ID |
|---------|------|--------|
| `1` | 입력데이터 검증 및 표현 | `KR-GOV-KISA-1-01-CODE-001` |
| `2` | 보안 기능 | `KR-GOV-KISA-2-01-CODE-001` |
| `3` | 시간 및 상태 | `KR-GOV-KISA-3-01-CODE-001` |
| `4` | 에러 처리 | `KR-GOV-KISA-4-01-CODE-001` |
| `5` | 코드 품질 | `KR-GOV-KISA-5-01-CODE-001` |
| `6` | 캡슐화 | `KR-GOV-KISA-6-01-CODE-001` |
| `7` | API 오용 | `KR-GOV-KISA-7-01-CODE-001` |

---

## 3. 심각도 기준

| 심각도 | CVSS 점수 | 설명 |
|--------|---------|------|
| `CRITICAL` | 9.0 ~ 10.0 | RCE, SQL Injection, 인증 우회 |
| `HIGH` | 7.0 ~ 8.9 | 민감정보 노출, Command Injection |
| `MEDIUM` | 4.0 ~ 6.9 | XSS, CSRF, 정보 노출 |
| `LOW` | 0.1 ~ 3.9 | 코드 품질, 약한 암호화 사용 |
| `INFO` | 0.0 | 참고 사항, 모범 사례 위반 |

---

## 4. 언어 코드

| 코드 | 파일 확장자 |
|------|-----------|
| `python` | `.py` |
| `javascript` | `.js`, `.mjs`, `.cjs` |
| `typescript` | `.ts`, `.tsx` |
| `java` | `.java` |
| `go` | `.go` |
| `csharp` | `.cs` |
| `php` | `.php` |
| `ruby` | `.rb` |

공통 룰(언어 무관)은 `"languages": []` 또는 생략합니다.

---

## 5. 패턴 작성 모범 사례

### 5-1. 탐지율 vs 오탐율 균형

```python
# ❌ 과도하게 넓은 패턴 (오탐 증가)
"patterns": [r"execute\("]

# ✅ 정밀한 패턴 (오탐 감소)
"patterns": [
    r'execute\(["\']?\s*["\']?\s*\+',      # 문자열 연결
    r'\.execute\([^?][^"]*%[sd]',           # % 포맷
    r'\.execute\(f["\']',                    # f-string
]
```

### 5-2. 다중 패턴 활용

여러 패턴을 나열하면 **OR 조건**으로 동작합니다:

```python
"patterns": [
    r'md5\(',
    r'hashlib\.md5',
    r'MD5\.new\(',
    r'new MD5\(',
]
```

### 5-3. L2 Taint 분석

L2 엔진은 소스→싱크 데이터 흐름을 추적합니다:

```python
"engine_tier": "L2",
"taint_sources": [
    "request.GET",
    "request.POST",
    "request.json()",
    "input()",
],
"taint_sinks": [
    "os.system(",
    "subprocess.Popen(",
    "exec(",
    "eval(",
],
```

---

## 6. ISMS-P 통제항목 코드

| 코드 | 통제항목 | 설명 |
|------|---------|------|
| `2.7.1` | 암호정책 적용 | 암호화 알고리즘, 키 관리 |
| `2.7.3` | 암호키 관리 | 하드코딩 금지, 안전한 보관 |
| `2.10.1` | 보안 요구사항 정의 | SQL/XSS/Command Injection |
| `2.10.2` | 보안 요구사항 검토 | 설계 단계 보안 검토 |
| `2.10.3` | 시험과 검증 | 보안 테스트, 취약점 스캔 |
| `2.11.2` | 이상행위 분석 | 로그 분석, 모니터링 |

---

## 7. 새 룰 추가 절차

### Step 1: 룰 정의
`rules/rules_v5_extended.py`에 룰을 추가합니다:

```python
NEW_RULE = {
    "id":          "KR-GOV-KISA-1-XX-CODE-001",
    "message":     "새로운 취약점 설명",
    "severity":    "HIGH",
    "confidence":  "HIGH",
    "engine_tier": "L1",
    "languages":   ["python"],
    "patterns":    [r"취약한_패턴\("],
    "taint_sources": [],
    "taint_sinks":   [],
    "metadata": {
        "kisa_code":      "CWE-XXX",
        "kisa_category":  "카테고리명",
        "owasp_2025":     "AXX",
        "cwe_ids":        ["CWE-XXX"],
        "isms_p_control": "2.10.1",
        "cvss_base":      7.5,
        "fix_guide":      "수정 가이드",
        "references":     [],
    },
}
```

### Step 2: 테스트 작성
`tests/test_rules.py`에 테스트를 추가합니다:

```python
def test_new_rule_detected(scan_python, tmp_path):
    vuln_code = "result = 취약한_패턴(user_input)"
    f = tmp_path / "test.py"
    f.write_text(vuln_code)
    findings, _ = scan_python([str(f)])
    ids = [fi["rule_id"] for fi in findings]
    assert "KR-GOV-KISA-1-XX-CODE-001" in ids
```

### Step 3: 검증
```bash
make test-rules            # 룰 테스트만 실행
python scripts/export_rules.py --severity HIGH   # HIGH 룰 내보내기 확인
```

---

## 8. IaC 룰 추가

IaC 룰은 `iac_rules/iac_scanner.py`의 `IAC_RULES` 딕셔너리에 추가합니다:

```python
{
    "id":          "IAC-DOCKER-XXX",
    "iac_type":    "dockerfile",          # dockerfile/kubernetes/terraform
    "severity":    "HIGH",
    "message":     "IaC 취약점 설명",
    "pattern":     r"취약한_지시자",
    "fix":         "안전한 대안",
    "references":  ["https://docs.docker.com/..."],
}
```

---

## 9. 룰 내보내기

```bash
# 전체 룰셋을 JSON/CSV/Markdown으로 내보내기
python scripts/export_rules.py

# 특정 심각도만 내보내기
python scripts/export_rules.py --severity CRITICAL --format json --output-dir /tmp/rules
```

---

*룰 작성 가이드 v5.0.0 | 최종 수정: 2026-03*
