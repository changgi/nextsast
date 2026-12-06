# NextSAST v5.0 — 빠른 시작 가이드

## 1. 설치

### 요구 사항
- Python 3.10 이상
- Git

### 개발 환경 설정 (자동)

```bash
git clone https://github.com/your-org/nextsast.git
cd nextsast
bash scripts/setup_dev.sh
```

### 수동 설치

```bash
pip install -r requirements.txt
mkdir -p data nextsast-results
```

---

## 2. 기본 SAST 스캔

```bash
# 단일 경로 스캔 (HIGH 이상)
python main.py --path ./myapp --severity HIGH

# CRITICAL만 탐지
python main.py --path ./myapp --severity CRITICAL

# AI 에이전트 활성화 (심층 분석)
python main.py --path ./myapp --enable-agents

# 모든 리포트 형식 출력
python main.py --path ./myapp --report html,json,sarif --output-dir ./results
```

---

## 3. 서브커맨드

### IaC 스캔
```bash
# 인프라 코드 보안 스캔
python main.py iac --path ./infra --severity MEDIUM

# JSON 출력
python main.py iac --path ./infra --json --output-dir ./results
```

### CVE 동기화
```bash
# 전체 동기화 (NVD + KEV + EPSS + KISA)
python main.py cve-sync --full --sync-kisa

# NVD만 동기화
python main.py cve-sync

# API 키 설정 (속도 제한 해제)
NVD_API_KEY=your-key python main.py cve-sync --full
```

### SCA 스캔
```bash
# 소프트웨어 구성 분석
python main.py sca --path ./myapp

# Grype 엔진 지정
python main.py sca --path ./myapp --engine grype
```

### 신뢰성 분석
```bash
python main.py reliability --path ./myapp --project my-service

# DORA 메트릭 포함 JSON 출력
python main.py reliability --path ./myapp --json
```

### AI BOM 생성
```bash
# AI/ML 라이브러리 목록 및 Shadow AI 탐지
python main.py aibom --path ./ml-project --project fraud-detector

# 승인된 라이브러리 목록 지정
python main.py aibom --path ./ml-project \
    --approved openai,torch,scikit-learn \
    --output-dir ./results
```

### REST API 서버
```bash
# 서버 시작
python main.py api --port 8000

# 프로덕션 모드
NEXTSAST_API_KEY=secure-key python main.py api --workers 4
```

### CI 통합 YAML 생성
```bash
# GitHub Actions
python main.py ci --platform github --output .github/workflows/

# 5개 플랫폼 전체 생성
python main.py ci --platform all --output ./ci-configs
```

---

## 4. CI/CD 통합 예시

### GitHub Actions (자동 생성)
```yaml
# .github/workflows/nextsast.yml
- name: NextSAST 보안 스캔
  run: |
    pip install -r requirements.txt
    python main.py --path . --severity HIGH \
      --report sarif --output-dir ./results
  
- name: SARIF 업로드
  uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: ./results/nextsast-results.sarif
```

### GitLab CI
```yaml
nextsast-scan:
  image: python:3.12
  script:
    - pip install -r requirements.txt
    - python main.py --path . --severity HIGH --report sarif
  artifacts:
    reports:
      sast: nextsast-results.sarif
```

---

## 5. 주요 옵션

| 옵션 | 기본값 | 설명 |
|------|--------|------|
| `--path` | `.` | 스캔 대상 경로 |
| `--severity` | `HIGH` | 최소 심각도 (CRITICAL/HIGH/MEDIUM/LOW/INFO) |
| `--report` | `json` | 출력 형식 (html,json,sarif — 쉼표 구분) |
| `--output-dir` | `./nextsast-results` | 결과 저장 경로 |
| `--enable-agents` | 비활성 | AI 에이전트 활성화 |
| `--no-color` | 비활성 | 컬러 출력 비활성 (CI 환경) |

---

## 6. 결과 해석

### 종료 코드
```
0 → 취약점 없음 (또는 기준 미만)
1 → HIGH 이상 발견
2 → CRITICAL 발견
3 → ISMS-P 컴플라이언스 위반
4 → SCA CRITICAL CVE 발견
5 → Shadow AI 탐지
6 → 플랫폼 보안 위반
7 → 신뢰성 F등급
```

### Finding 항목 예시
```json
{
  "rule_id":       "KR-GOV-KISA-1-01-CODE-001",
  "severity":      "CRITICAL",
  "filepath":      "app/views.py",
  "line":          42,
  "message":       "SQL Injection: 사용자 입력이 쿼리에 직접 삽입됩니다",
  "kisa_code":     "CWE-89",
  "owasp_2025":    "A03:2025",
  "isms_p_control":"2.10.1",
  "cvss_base":     9.8,
  "fix_guide":     "Prepared Statement 또는 ORM을 사용하십시오"
}
```

---

## 7. Docker로 실행

```bash
# 이미지 빌드
docker build -t nextsast:5.0.0 .

# 현재 디렉토리 스캔
docker run --rm \
  -v $(pwd):/workspace:ro \
  -v $(pwd)/results:/app/nextsast-results \
  nextsast:5.0.0 \
  python main.py --path /workspace --severity HIGH --report html,sarif

# docker-compose 전체 스택
docker compose up -d
```

---

## 8. Makefile 단축 명령

```bash
make test          # 전체 테스트 실행
make test-cov      # 커버리지 포함 테스트
make scan-all      # 전체 스캔 (SAST+IaC+Reliability+AIBOM+SCA)
make api           # REST API 서버 기동
make docker-build  # Docker 이미지 빌드
make ci-all        # 5개 플랫폼 CI YAML 생성
make check         # 코드 품질 검사 (py_compile + pyflakes)
```
