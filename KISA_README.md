# KISA 보호나라 연동 가이드

## 개요
NextSAST v5.0은 한국인터넷진흥원(KISA) 보호나라 RSS를 직접 수집하여
NVD/EPSS/KEV 글로벌 데이터와 융합한 **한국 특화 위협 인텔리전스**를 제공합니다.

## RSS 채널 (5개)
| 채널 | RSS URL | 폴링 주기 |
|------|---------|----------|
| 보안공지 | https://www.boho.or.kr/kr/rss.do?bbsId=B0000133 | 15분 |
| 취약점 정보 | https://www.boho.or.kr/kr/rss.do?bbsId=B0000302 | 15분 |
| 공지사항 | https://www.boho.or.kr/kr/rss.do?bbsId=B0000132 | 1시간 |
| 경보단계 | https://www.boho.or.kr/kr/rss.do?bbsId=B0000342 | 15분 |
| 보고서/가이드 | https://www.boho.or.kr/kr/rss.do?bbsId=B0000127 | 6시간 |

## 빠른 시작
```bash
# 1. KISA 단독 동기화
python main.py cve-sync --sync-kisa

# 2. NVD 전체 + KISA 통합 동기화
python main.py cve-sync --full --sync-kisa

# 3. 독립 실행
python -c "
from kisa.kisa_collector import KISACollector
from kisa.kisa_db import extend_db
from cve_pipeline.cve_db import CVEDatabase, init_db, migrate_kisa

init_db('nextsast.db')
db = CVEDatabase('nextsast.db')
migrate_kisa(db._conn)
extend_db(db._conn)

col = KISACollector(db=db)
print(col.get_current_alert_level())   # 현재 경보단계
col.sync_all(fetch_detail=True)        # 5채널 전체 수집
"
```

## 한국 리스크 공식
```
KR_RiskScore = RiskScore × AlertBoost + KR_Impact × 0.20

AlertBoost:  정상=1.00 / 관심=1.05 / 주의=1.10 / 경계=1.20 / 심각=1.35
KR_Impact:   0~10  (한컴/한글/안랩/카카오/네이버 등 키워드 기반)
```

## 파일 구조
```
kisa/
├── __init__.py          # 패키지 초기화
├── kisa_collector.py    # RSS 5채널 수집 + 본문 파싱
├── kisa_db.py           # kisa_notice / kisa_vuln_item / cyber_alert DB
└── kisa_enricher.py     # KISA↔NVD 교차매핑 + KR_RiskScore 산정
```

## 수집 데이터 항목
- 게시글 메타: nttId, 제목, 게시일, 채널, 우선순위
- CVE ID 목록 (정규식 전체 추출)
- 영향받는 제품명 (테이블 파싱)
- 취약점 한국어 명칭
- 해결/조치 방안 요약
- 참고 URL (외부 링크)
- 한국영향도 점수 (0~10)
- 긴급도 분류 (EMERGENCY / URGENT / NORMAL)
- 사이버위기 경보단계 (정상/관심/주의/경계/심각)

## DB 테이블
```sql
kisa_notice      -- 공지 메타 + CVE IDs + 한국영향도
kisa_vuln_item   -- CVE별 제품명·한국어 취약점명 상세
cyber_alert      -- 경보단계 이력 (승격/강하 타임라인)

-- cve 테이블 추가 컬럼
kisa_notice_id, kisa_pub_date, kisa_urgency,
kr_impact_score, kr_risk_score
```

## ISMS-P 연계
| 항목 | 내용 |
|------|------|
| 2.8.2 취약점 관리 | EMERGENCY 공지 → PR Gate 즉시 강화 |
| 2.8.3 패치 관리 | CVE·패치 버전 자동 수집 및 Jira 연동 |
| 2.11.2 모니터링 | 15분 폴링 + 경보단계 변동 실시간 감지 |
| 감사 증적 | KISA 공지 URL·날짜·CVE 목록 DB 영구 저장 |
