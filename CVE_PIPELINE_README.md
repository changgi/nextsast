# NextSAST v5.0 — CVE 파이프라인 사용 가이드

## 아키텍처 (기획서 섹션 2~5 구현)

```
NVD API v2 ──┐
CISA KEV  ──┤
EPSS API  ──┤──► CVEDatabase (SQLite) ──► RiskEngine ──► VEXManager
GitHub GHSA─┤     337,283개+ CVE           3D 점수           CycloneDX
OSV       ──┘                              IMMINENT/HIGH     오탐 제거
                                           /MONITOR/DEFER
```

## 빠른 시작

### 1. DB 초기화
```bash
python -m cve_pipeline.cve_cli init
```

### 2. 전체 CVE 동기화 (최초 1회)
```bash
# NVD API 키 발급: https://nvd.nist.gov/developers/request-an-api-key
export NVD_API_KEY="your-api-key"
python -m cve_pipeline.cve_cli sync --mode full

# API 키 없이 실행 (6초/req 제한 — 수 시간 소요)
python -m cve_pipeline.cve_cli sync --mode full --sources kev,epss,ghsa
```

### 3. 일일 증분 업데이트
```bash
python -m cve_pipeline.cve_cli sync --mode incremental
```

### 4. 자동 갱신 데몬 (24시간 간격)
```bash
python -m cve_pipeline.cve_cli daemon --interval 24
```

### 5. CVE 검색
```bash
# KEV 등재 + CRITICAL
python -m cve_pipeline.cve_cli search --kev --severity CRITICAL

# EPSS 0.088 이상 (공격 임박)
python -m cve_pipeline.cve_cli search --epss-min 0.088

# IMMINENT 티어
python -m cve_pipeline.cve_cli search --tier IMMINENT

# 패키지별
python -m cve_pipeline.cve_cli search --package log4j
```

### 6. 리스크 점수 분석
```bash
python -m cve_pipeline.cve_cli risk --cve-id CVE-2021-44228
python -m cve_pipeline.cve_cli risk --asset-weight 5.0  # 전체 재계산
```

### 7. VEX 오탐 처리
```bash
# 영향 없음으로 처리
python -m cve_pipeline.cve_cli vex set \
  --cve-id CVE-2021-44228 \
  --project my-project \
  --state not_affected \
  --justification vulnerable_code_not_in_execute_path \
  --detail "JNDI Lookup 기능 비활성화됨"

# CycloneDX v1.6 VEX JSON 내보내기
python -m cve_pipeline.cve_cli vex export --project my-project

# 오탐 제거 통계
python -m cve_pipeline.cve_cli vex stats --project my-project
```

## 3차원 리스크 공식 (기획서 3.2)

```
RiskScore = CVSS×0.30 + EPSS×100×0.30 + KEV×0.25 + Ransomware×0.10 + Asset×0.15

의사결정 티어:
  IMMINENT  KEV 등재 또는 랜섬웨어 → 24~48h 즉각 조치
  HIGH      EPSS≥0.088 AND CVSS≥7.0 → 14~30일
  MONITOR   EPSS 또는 CVSS 높음 (둘 다 아님) → 추적
  DEFER     모두 낮음 → 분기별 정기 패치
```

## 데이터 소스 현황

| 소스 | 규모 | 갱신 주기 | 용도 |
|------|------|-----------|------|
| NVD API v2 | 337,283개+ | 증분(매일) | 전체 CVE 원본 |
| CISA KEV | 1,540개+ | 매일 Full | 실제 악용 증거 |
| EPSS | ~200,000개 | 매일 CSV | 악용 예측 확률 |
| GitHub GHSA | 20,000개+ | 증분 | 패키지 생태계 |
| OSV | 온디맨드 | 스캔 시 | 버전 정밀 매핑 |
