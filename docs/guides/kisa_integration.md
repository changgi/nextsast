# NextSAST v5.0 — KISA 보호나라 연동 가이드

## 개요

NextSAST v5.0은 한국인터넷진흥원(KISA) 보호나라의 RSS 피드를 실시간으로 수집하여
한국형 리스크 점수(`KR_RiskScore`)를 산출하고, CVE DB와 교차 보강합니다.

---

## RSS 채널 (5개)

| 채널 | URL |
|------|-----|
| 보안 공지 | `https://www.boho.or.kr/kr/rss.do?bbsId=B0000133` |
| 취약점 정보 | `https://www.boho.or.kr/kr/rss.do?bbsId=B0000302` |
| 공지사항 | `https://www.boho.or.kr/kr/rss.do?bbsId=B0000132` |
| 경보단계 | `https://www.boho.or.kr/kr/rss.do?bbsId=B0000342` |
| 보고서/가이드 | `https://www.boho.or.kr/kr/rss.do?bbsId=B0000127` |

---

## KR_RiskScore 공식

```
KR_RiskScore = RiskScore × AlertBoost + KR_Impact × 0.20

AlertBoost (경보 단계별 가중치):
  정상  → 1.00  (패널티 없음)
  관심  → 1.05  (+5%)
  주의  → 1.10  (+10%)
  경계  → 1.20  (+20%)
  심각  → 1.35  (+35%)

KR_Impact: 해당 CVE의 KISA 공지 기반 영향 점수 (0~5)
```

### 계산 예시

```python
# CVSS 9.8, KEV, EPSS 0.91, 경보 단계 '경계'
base_risk_score = 82.5      # CVSS+KEV+EPSS 융합 점수
kr_impact       = 4         # KISA 공지 기반 점수
alert_boost     = 1.20      # 경계 단계

kr_risk = 82.5 × 1.20 + 4 × 0.20
        = 99.0 + 0.8
        = 99.8
```

---

## CVE 동기화 (KISA 포함)

```bash
# KISA 보호나라 포함 전체 동기화
python main.py cve-sync --full --sync-kisa

# KISA만 동기화
python main.py cve-sync --kisa-only
```

---

## API 사용 예시

```python
from cve_pipeline.cve_db import CVEDatabase
from kisa.kisa_enricher import KISAEnricher, ALERT_BOOST

# DB 초기화
db = CVEDatabase(db_path="./data/nextsast.db")

# KISA Enricher
enricher = KISAEnricher(db)

# 경보 단계 적용
boost = enricher.apply_alert_boost("경계")

# KR_RiskScore 계산
result = enricher.calc_kr_risk_score(
    base_risk_score=82.5,
    kr_impact=4,
    alert_level="경계"
)
print(result)
# {
#   "kr_risk_score": 99.8,
#   "base_risk_score": 82.5,
#   "alert_boost": 1.20,
#   "alert_level": "경계",
#   "kr_impact": 4
# }

# 특정 CVE KISA 보강 정보 조회
cve_info = enricher.enrich_cve_with_kisa("CVE-2024-12345")

# 즉시 조치 필요 CVE 목록 (7일 이내 위험)
actions = enricher.get_action_required(days=7)
```

---

## ISMS-P 컴플라이언스 연동

### 경보 단계별 패널티

KISA 경보 단계가 높을수록 ISMS-P 준수 점수에 패널티가 적용됩니다:

```python
from compliance.isms_mapper import ISMSMapper

mapper = ISMSMapper()

# 경보 단계 '경계' 적용 시
report = mapper.analyze(findings, alert_level="경계")

print(f"준수 점수: {report.overall_score:.1f}점")
print(f"경보 패널티: -{report.alert_penalty:.1f}점 (경계)")
```

---

## 자동화 스케줄링

```bash
# cron 예시: 매일 오전 6시 동기화
0 6 * * * cd /opt/nextsast && python main.py cve-sync --full --sync-kisa

# Docker Compose (nextsast-cve-sync 서비스 활성화)
docker compose up nextsast-cve-sync -d
```

---

## 주의 사항

1. **네트워크**: `www.boho.or.kr` 아웃바운드 HTTP 접근이 필요합니다.
2. **수집 주기**: RSS 피드는 보통 1일 1~2회 갱신됩니다.
3. **경보 단계**: 수동 입력 또는 RSS 경보 채널 자동 파싱으로 설정합니다.
4. **저작권**: KISA 공개 데이터는 공공누리 라이선스를 따릅니다.
