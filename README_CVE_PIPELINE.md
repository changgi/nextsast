# NextSAST v5.x — CVE Intelligence Pipeline

## 개요
기획서 「지능형 소프트웨어 공급망 보안 및 ISMS-P 컴플라이언스」의 전체 아키텍처 구현체.
NVD 337,283개+ CVE 전체를 로컬 DB에 동기화하고, CVSS×EPSS×KEV 3차원 리스크로 우선순위를 자동 산정합니다.

## 아키텍처
```
NVD API v2 (337,283+)   ─┐
CISA KEV (1,540+)        ─┤
EPSS v3 (전체 CSV)       ─┼─→ CVEPipeline → SQLite CVE DB → RiskEngine → NextSAST Scan
GitHub Advisory (20,000+)─┤                                               ↓
OSV (구글 오픈소스)       ─┘                                         VEX Manager
                                                                       ↓
                                                              ISMS-P 감사 대장
```

## 빠른 시작

### 1. 최초 전체 동기화 (약 337,000개 CVE)
```bash
# NVD API 키 없이 (공개키: 6 req/30s — 수 시간 소요)
python cve_sync.py --full

# NVD API 키 사용 권장 (50 req/30s — 30~60분)
python cve_sync.py --full --nvd-key YOUR_NVD_API_KEY
```
> NVD API 키 무료 발급: https://nvd.nist.gov/developers/request-an-api-key

### 2. 증분 업데이트 (이후 매일)
```bash
python cve_sync.py                          # 마지막 동기화 이후 변경분만 수집
python cve_sync.py --schedule 24            # 24시간 자동 스케줄러
```

### 3. 현황 확인
```bash
python cve_sync.py --status                 # DB 통계
python cve_sync.py --top-threats            # 상위 위협 CVE Top 20
python cve_sync.py --check log4j@2.14.1    # 특정 패키지 CVE 조회
```

### 4. NextSAST 스캔과 통합
```bash
python main.py --path ./src --enable-agents --enable-predictive
# Agent-9가 자동으로 CVE DB 조회 + SCA 수행
```

## 데이터 소스 (기획서 섹션 2)

| 소스 | 수집 방식 | 데이터 | 갱신 주기 |
|------|-----------|--------|-----------|
| NVD API v2 | REST 페이지네이션 (2,000/청크) | 337,283+ CVE | 매일 증분 |
| CISA KEV | JSON 직접 수집 | 1,540+ 실악용 CVE | 매일 |
| EPSS v3 | CSV 벌크 다운로드 | 전체 CVE 악용확률 | 매일 |
| GitHub Advisory | REST /advisories | 20,000+ 패키지 취약점 | 매일 |
| OSV | REST /v1/query | 언어별 생태계 | 온디맨드 |

## 3차원 리스크 공식 (기획서 섹션 3.2)

```
RiskScore = CVSS×0.30 + EPSS_norm×0.30 + KEV×0.25 + Ransomware×0.10 + Asset×0.05

의사결정 트리:
  IMMINENT (48h): KEV 등재 OR 랜섬웨어 캠페인 악용
  HIGH     (30d): EPSS≥0.088 AND CVSS≥7.0
  MONITOR  (분기): EPSS≥0.088 OR CVSS≥7.0
  DEFER    (연간): 나머지
```

## VEX 상태 관리 (기획서 섹션 5.2)

```python
from vex import VEXManager
from cve_pipeline import CVEDatabase

db  = CVEDatabase()
vex = VEXManager(db)

# 오탐 처리 (not_affected)
vex.set_state(
    cve_id        = "CVE-2021-44228",
    project_id    = "my-project",
    state         = "not_affected",
    justification = "vulnerable_code_not_in_execute_path",
    detail        = "JNDI Lookup 기능 완전 비활성화",
    approved_by   = "CISO"
)

# CycloneDX VEX JSON 내보내기
cdx = vex.export_cyclonedx("my-project", "My Application")
```

## ISMS-P 컴플라이언스 매핑 (기획서 섹션 6)

| ISMS-P 항목 | 구현 기능 |
|-------------|----------|
| 2.8.2 보안요구사항 시험 | PR 단계 CRITICAL CVE 자동 차단 (Quality Gate) |
| 2.8.3 환경 분리 | KEV/EPSS 기반 운영 배포 승인 게이트 |
| 2.11.2 취약점 점검 | 매일 증분 동기화 + 신규 CVE 즉시 알림 |
| 감사 증적 | VEX 승인 대장 자동 생성, SHA-256 감사 로그 |

## 파일 구조

```
cve_pipeline/
├── __init__.py         CVEDatabase, CVEPipeline, RiskEngine 공개 API
├── cve_db.py           SQLite 스키마 (cve/kev/ghsa/osv/vex/sync_meta)
├── nvd_collector.py    NVD API v2 Full/Incremental Sync
├── kev_collector.py    CISA KEV JSON 수집
├── epss_collector.py   EPSS v3 CSV 벌크 + API fallback
├── ghsa_collector.py   GitHub Advisory + OSV 수집
├── pipeline.py         멀티소스 오케스트레이터 + 스케줄러
└── risk_engine.py      3차원 리스크 공식 + 의사결정 트리

vex/
└── __init__.py         CycloneDX VEX 상태 관리 + ISMS-P 감사 대장

agents/
└── agent9_cve.py       Agent-9: CVE Intelligence (SCA + 패키지 매칭)

cve_sync.py             독립 CLI 실행 스크립트
data/nextsast_cve.db    SQLite CVE 로컬 DB (자동 생성)
```
