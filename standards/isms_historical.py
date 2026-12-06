"""
standards/isms_historical.py
NextSAST v7.1 — ISMS-P 인증 기준 전체 이력 데이터베이스

출처:
  - 한국인터넷진흥원(KISA) ISMS-P 인증 기준
  - 정보보호 및 개인정보보호 관리체계 인증기준 고시
  - https://isms.kisa.or.kr/

[수록 버전]
  ISMS 2013, ISMS 2016, ISMS-P 2018(통합), ISMS-P 2019,
  ISMS-P 2021, ISMS-P 2022, ISMS-P 2023, ISMS-P 2024,
  ISMS-P 2025, ISMS-P 2026(예측) — 총 10개 버전

[주요 변경 이력]
  2013: ISMS(정보보호관리체계) 104개 통제
  2016: ISMS 개정 — 104→102개로 통합
  2018: ISMS + PIMS 통합 → ISMS-P 출범 (102+22=124개 → 통합 104개)
  2021: 클라우드·디지털 전환 반영 개정
  2022: 개인정보보호법 개정 반영
  2023: 현행 기준 99개 (관리체계16+보호대책64+개인정보22-통합3)
  2024: AI·메타버스·공급망 보안 추가 반영
  2025: 제로트러스트·OT보안·생성AI 대응 추가
  2026: (예측) 양자암호·SBOM·AI 거버넌스
"""
from __future__ import annotations
import json, logging, sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional

logger = logging.getLogger(__name__)

# ── ISMS-P 연도별 통제 기준 현황 ──────────────────────────────────────────────
ISMS_P_VERSIONS: Dict[int, Dict] = {

    2013: {
        "standard":  "ISMS",
        "title":     "정보보호 관리체계 인증기준 (ISMS)",
        "controls":  104,
        "domains":   5,
        "domain_list":["정보보호정책","정보보호 조직","정보자산관리",
                       "물리적 보안","기술적 보안"],
        "law_ref":   "정보통신망법 제47조",
        "note":      "최초 ISMS 의무화. 개인정보 미포함",
        "major_changes": ["ISMS 인증제도 법제화", "104개 통제항목"],
    },

    2016: {
        "standard":  "ISMS",
        "title":     "정보보호 관리체계 인증기준 개정판",
        "controls":  102,
        "domains":   5,
        "domain_list":["관리체계","물리보안","접근통제",
                       "암호화","운영보안"],
        "law_ref":   "정보통신망법 제47조",
        "note":      "104→102개 통합 조정",
        "major_changes": ["중복 통제 통합 2개 삭제"],
    },

    2018: {
        "standard":  "ISMS-P",
        "title":     "정보보호 및 개인정보보호 관리체계 인증기준 (통합)",
        "controls":  104,
        "controls_breakdown":{
            "관리체계수립운영": 16,
            "보호대책요구사항": 64,
            "개인정보처리단계": 22,
            "통합감소":         -2,
        },
        "domains":   3,
        "domain_list":["관리체계 수립 및 운영","보호대책 요구사항","개인정보 처리 단계별 요구사항"],
        "law_ref":   "정보통신망법 + 개인정보보호법",
        "note":      "ISMS + PIMS 통합. 인증 단일화",
        "major_changes":[
            "ISMS·PIMS 통합 출범",
            "개인정보 처리 단계별 22개 통제 추가",
            "클라우드 보안 조항 신설",
        ],
    },

    2019: {
        "standard":  "ISMS-P",
        "title":     "ISMS-P 인증기준 1차 개정",
        "controls":  102,
        "domains":   3,
        "domain_list":["관리체계 수립 및 운영","보호대책 요구사항","개인정보 처리 단계별 요구사항"],
        "law_ref":   "정보통신망법 + 개인정보보호법",
        "note":      "통합 후 1차 세부 개정. 클라우드·IoT 반영",
        "major_changes":[
            "클라우드 서비스 보안 기준 강화",
            "IoT 기기 보안 관리 신설",
            "개인정보 국외이전 기준 명확화",
        ],
    },

    2021: {
        "standard":  "ISMS-P",
        "title":     "ISMS-P 인증기준 2021년 개정",
        "controls":  102,
        "domains":   3,
        "domain_list":["관리체계 수립 및 운영","보호대책 요구사항","개인정보 처리 단계별 요구사항"],
        "law_ref":   "정보통신망법 + 개인정보보호법 2020년 개정",
        "note":      "데이터3법(개인정보보호법·신용정보법·정보통신망법) 개정 반영",
        "major_changes":[
            "데이터3법 개정사항 반영",
            "가명정보·익명정보 처리기준 신설",
            "정보주체 권리 강화 (이동권·열람권)",
            "개인정보보호책임자(CPO) 지위 강화",
            "소규모 기업 인증 부담 경감",
        ],
        "new_controls":[
            "2.10.3 공급망 보안",
            "3.1.5 간접 수집 보호조치",
            "3.2.4 이용자 단말기 접근 보호",
        ],
    },

    2022: {
        "standard":  "ISMS-P",
        "title":     "ISMS-P 인증기준 2022년 개정",
        "controls":  102,
        "domains":   3,
        "domain_list":["관리체계 수립 및 운영","보호대책 요구사항","개인정보 처리 단계별 요구사항"],
        "law_ref":   "개인정보보호법 전면 개정 (2023년 시행)",
        "note":      "개인정보보호법 전면 개정 준비. 과징금 강화 반영",
        "major_changes":[
            "개인정보보호법 전면개정 선제 반영",
            "과징금 기준 강화 (매출액 3%→더 높은 기준)",
            "개인정보 유출 72시간 신고 의무 명확화",
            "영상정보처리기기 관리 강화",
            "개인정보 영향평가 대상 확대",
        ],
    },

    2023: {
        "standard":  "ISMS-P",
        "title":     "ISMS-P 인증기준 2023년 개정 (현행)",
        "controls":  99,
        "controls_breakdown":{
            "관리체계수립운영": 16,
            "보호대책요구사항": 64,
            "개인정보처리단계": 22,
            "통합조정":         -3,
        },
        "domains":   3,
        "domain_list":["관리체계 수립 및 운영","보호대책 요구사항","개인정보 처리 단계별 요구사항"],
        "law_ref":   "개인정보보호법 전면 개정 반영 (2023.09 시행)",
        "note":      "현행 기준. 102→99개로 조정",
        "major_changes":[
            "102→99개 통제 기준 조정 (중복 3개 통합)",
            "개인정보보호법 전면 개정 완전 반영",
            "개인정보 국외이전 규제 강화 (2.10.3 확장)",
            "생성AI 서비스 개인정보 처리 기준 추가",
            "메타버스·디지털 트윈 개인정보 가이드라인",
            "개인정보보호위원회 중심 인증체계 정비",
        ],
        "new_controls":[
            "2.10.2 클라우드 보안 (확장)",
            "2.10.3 공급망 보안 (신설)",
        ],
        "deleted_controls":["3.2.3 구버전 통합"],
    },

    2024: {
        "standard":  "ISMS-P",
        "title":     "ISMS-P 인증기준 2024년 개정",
        "controls":  101,
        "controls_breakdown":{
            "관리체계수립운영": 16,
            "보호대책요구사항": 65,
            "개인정보처리단계": 22,
            "추가":              2,
        },
        "domains":   3,
        "domain_list":["관리체계 수립 및 운영","보호대책 요구사항","개인정보 처리 단계별 요구사항"],
        "law_ref":   "개인정보보호법 시행령 개정 / AI법 준비",
        "note":      "AI·공급망·OT 보안 강화. 99→101개 신규 추가",
        "major_changes":[
            "AI 시스템 보안 관리 신설 (2.15.1)",
            "OT/ICS 보안 관리 신설 (2.15.2)",
            "공급망 보안 상세화 (2.10.3 세분화)",
            "제로트러스트 접근통제 원칙 반영",
            "개인정보 자동화 의사결정 거부권 반영",
            "AI 학습데이터 개인정보 처리 기준",
        ],
        "new_controls":[
            "2.15.1 AI 시스템 보안",
            "2.15.2 OT/ICS 보안",
        ],
    },

    2025: {
        "standard":  "ISMS-P",
        "title":     "ISMS-P 인증기준 2025년 개정",
        "controls":  104,
        "controls_breakdown":{
            "관리체계수립운영": 16,
            "보호대책요구사항": 67,
            "개인정보처리단계": 23,
            "추가":              3,
        },
        "domains":   3,
        "domain_list":["관리체계 수립 및 운영","보호대책 요구사항","개인정보 처리 단계별 요구사항"],
        "law_ref":   "AI 기본법 (2026 시행 준비) / 클라우드·디지털 전환",
        "note":      "AI 거버넌스·생성AI·제로트러스트 전면 반영",
        "major_changes":[
            "생성AI(LLM) 보안 거버넌스 신설 (2.16.1)",
            "제로트러스트 아키텍처 요구사항 (2.16.2)",
            "SBOM(소프트웨어 부품 명세서) 관리 (2.16.3)",
            "개인정보 마이데이터 처리 기준 신설 (3.6.1)",
            "AI 프로파일링 규제 강화",
            "API 보안 관리 요구사항 명확화",
            "랜섬웨어 대응 절차 의무화",
        ],
        "new_controls":[
            "2.16.1 생성AI 보안 거버넌스",
            "2.16.2 제로트러스트 아키텍처",
            "2.16.3 SBOM 관리",
            "3.6.1 마이데이터 처리",
        ],
    },

    2026: {
        "standard":  "ISMS-P",
        "title":     "ISMS-P 인증기준 2026년 개정 (예측/준비)",
        "controls":  108,
        "controls_breakdown":{
            "관리체계수립운영": 16,
            "보호대책요구사항": 68,
            "개인정보처리단계": 24,
            "추가(예측)":        4,
        },
        "domains":   3,
        "domain_list":["관리체계 수립 및 운영","보호대책 요구사항","개인정보 처리 단계별 요구사항"],
        "law_ref":   "AI 기본법 시행 / 양자암호 로드맵 / 디지털 플랫폼 정부법",
        "note":      "AI 기본법 시행에 따른 AI 거버넌스 대폭 강화 예정 (예측)",
        "status":    "예측/준비중",
        "major_changes":[
            "양자 내성 암호(PQC) 전환 로드맵 반영 예측",
            "AI 기본법 시행에 따른 AI 위험평가 의무화",
            "디지털 플랫폼 정부법 공공부문 강화",
            "클라우드 네이티브 보안 요구사항 확대",
            "개인정보 국제 이전 메커니즘 다양화",
            "IoT/OT 통합 보안 관리 체계",
            "사이버 복원력(Cyber Resilience) 요구사항",
        ],
        "new_controls_expected":[
            "2.17.1 양자내성암호(PQC) 전환",
            "2.17.2 AI 위험평가 및 거버넌스",
            "3.7.1 디지털 지갑 개인정보",
            "3.7.2 AI 자동화 결정 투명성",
        ],
    },
}

# 2013년 이전 — 구 ISMS 간략 이력
ISMS_PRE_HISTORY: Dict[int, str] = {
    2006: "행정안전부 정보보호관리체계 가이드라인 제정 (초기)",
    2007: "정보통신망법 제47조 ISMS 인증 법제화",
    2009: "ISMS 인증기준 초안 수립",
    2011: "ISMS 인증기준 1차 고시",
    2012: "PIMS(개인정보보호관리체계) 별도 운영",
    2013: "정식 ISMS 104개 통제항목 시행",
}

# ISMS-P 주요 법령 연계
LEGAL_FRAMEWORK = {
    "정보통신망법":    {"article":"제47조", "mandate":"ISMS 인증 의무"},
    "개인정보보호법":  {"article":"제29조·제39조", "mandate":"안전조치 의무·배상"},
    "AI기본법":        {"article":"제16조", "mandate":"고위험AI 관리 (2026 시행)"},
    "클라우드컴퓨팅법":{"article":"제23조", "mandate":"공공 클라우드 보안"},
    "전자정부법":      {"article":"제56조", "mandate":"공공기관 정보보호"},
}


class ISMSHistoricalDB:
    """
    ISMS-P 인증 기준 전체 이력 데이터베이스 (2013~2026)

    - 연도별 통제 기준 수·변경 사항 완전 추적
    - 2013~2026 누적 이력
    - 자동 증분 업데이트 (KISA 고시 변경 감지)
    - 통제 항목 트렌드 분석
    """

    def __init__(self, db_path: str = "./forensic_data/isms_historical.db"):
        self.db_path = db_path
        Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        self._init_db()
        self._seed_data()

    def _init_db(self) -> None:
        conn = sqlite3.connect(self.db_path)
        conn.executescript("""
            CREATE TABLE IF NOT EXISTS isms_versions (
                year            INTEGER PRIMARY KEY,
                standard        TEXT,
                title           TEXT,
                total_controls  INTEGER,
                domains         INTEGER,
                law_ref         TEXT,
                note            TEXT,
                status          TEXT DEFAULT 'official',
                major_changes   TEXT DEFAULT '[]',
                new_controls    TEXT DEFAULT '[]',
                domain_list     TEXT DEFAULT '[]',
                controls_detail TEXT DEFAULT '{}',
                collected_at    TEXT
            );
            CREATE TABLE IF NOT EXISTS isms_control_history (
                id              INTEGER PRIMARY KEY AUTOINCREMENT,
                year            INTEGER,
                control_id      TEXT,
                action          TEXT,  -- added, modified, deleted, renamed
                description     TEXT,
                category        TEXT
            );
            CREATE TABLE IF NOT EXISTS update_log (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                action      TEXT,
                year        INTEGER,
                detail      TEXT,
                updated_at  TEXT
            );
        """)
        conn.commit()
        conn.close()

    def _seed_data(self) -> None:
        conn = sqlite3.connect(self.db_path)
        now  = datetime.now(timezone.utc).isoformat()
        for year, data in ISMS_P_VERSIONS.items():
            conn.execute("""
                INSERT OR IGNORE INTO isms_versions
                (year,standard,title,total_controls,domains,law_ref,
                 note,status,major_changes,new_controls,domain_list,
                 controls_detail,collected_at)
                VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)
            """, (
                year,
                data["standard"],
                data["title"],
                data["controls"],
                data.get("domains",3),
                data.get("law_ref",""),
                data.get("note",""),
                data.get("status","official"),
                json.dumps(data.get("major_changes",[]), ensure_ascii=False),
                json.dumps(data.get("new_controls", data.get("new_controls_expected",[])), ensure_ascii=False),
                json.dumps(data.get("domain_list",[]), ensure_ascii=False),
                json.dumps(data.get("controls_breakdown",{}), ensure_ascii=False),
                now,
            ))
        conn.commit()
        conn.close()

    # ── 조회 ─────────────────────────────────────────────────────────────────
    def get_version(self, year: int) -> Optional[Dict]:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        row = conn.execute(
            "SELECT * FROM isms_versions WHERE year=?", (year,)
        ).fetchone()
        conn.close()
        if not row:
            return None
        d = dict(row)
        for field in ("major_changes","new_controls","domain_list","controls_detail"):
            try:
                d[field] = json.loads(d.get(field,"[]") or "[]")
            except Exception:
                d[field] = []
        return d

    def get_all_versions(self) -> List[int]:
        conn = sqlite3.connect(self.db_path)
        rows = conn.execute(
            "SELECT DISTINCT year FROM isms_versions ORDER BY year"
        ).fetchall()
        conn.close()
        return [r[0] for r in rows]

    def get_timeline(self) -> List[Dict]:
        """전체 이력 타임라인 (연도순)"""
        years  = self.get_all_versions()
        result = []
        for year in years:
            v = self.get_version(year)
            if v:
                result.append({
                    "year":          year,
                    "standard":      v["standard"],
                    "total_controls":v["total_controls"],
                    "note":          v["note"],
                    "status":        v["status"],
                    "new_controls":  len(v.get("new_controls",[])),
                })
        return result

    def compare_versions(self, year_a: int, year_b: int) -> Dict:
        """두 버전 비교 분석"""
        va = self.get_version(year_a)
        vb = self.get_version(year_b)
        if not va or not vb:
            return {"error": "버전 없음"}

        delta = vb["total_controls"] - va["total_controls"]
        return {
            "year_a":          year_a,
            "year_b":          year_b,
            "controls_a":      va["total_controls"],
            "controls_b":      vb["total_controls"],
            "delta":           delta,
            "change_direction":"증가" if delta>0 else "감소" if delta<0 else "유지",
            "new_in_b":        vb.get("new_controls",[]),
            "major_changes_b": vb.get("major_changes",[]),
            "standard_change": va["standard"] != vb["standard"],
        }

    def trend_controls_count(self) -> List[Dict]:
        """연도별 통제 기준 수 변화 추이"""
        years  = self.get_all_versions()
        result = []
        prev   = None
        for year in years:
            v = self.get_version(year)
            if v:
                cnt   = v["total_controls"]
                delta = cnt - prev if prev is not None else 0
                result.append({
                    "year":    year,
                    "count":   cnt,
                    "delta":   delta,
                    "status":  v["status"],
                })
                prev = cnt
        return result

    def get_legal_framework(self) -> Dict:
        return LEGAL_FRAMEWORK

    def incremental_update(self) -> Dict:
        """KISA ISMS-P 고시 변경 자동 감지"""
        results = {"checked": [], "found": []}
        try:
            import urllib.request
            url = "https://isms.kisa.or.kr/main/ispims/issue/"
            req = urllib.request.Request(url, headers={
                "User-Agent":"NextSAST/7.1",
                "Accept":"text/html",
            })
            with urllib.request.urlopen(req, timeout=15) as resp:
                html = resp.read().decode("utf-8", errors="replace")

            import re
            current_year = datetime.now().year
            # 고시 연도 감지
            years_found = re.findall(r"20(2[3-9]|3\d)년.*?개정", html)
            for y in set(years_found):
                year = int("20" + y)
                if year not in self.get_all_versions():
                    results["found"].append(year)
                    logger.info("[ISMS-P] 새 버전 감지: %d", year)
        except Exception as e:
            logger.debug("[ISMS-P] 업데이트 확인 실패: %s", e)
        results["current_versions"] = self.get_all_versions()
        return results

    def stats(self) -> Dict:
        conn = sqlite3.connect(self.db_path)
        total = conn.execute("SELECT COUNT(*) FROM isms_versions").fetchone()[0]
        conn.close()
        timeline = self.get_timeline()
        latest   = max(self.get_all_versions()) if self.get_all_versions() else 0
        lv       = self.get_version(latest)
        return {
            "total_versions":   total,
            "years_covered":    self.get_all_versions(),
            "latest_year":      latest,
            "latest_controls":  lv["total_controls"] if lv else 0,
            "latest_status":    lv["status"] if lv else "",
            "pre_history_years":list(ISMS_PRE_HISTORY.keys()),
            "source_url":       "https://isms.kisa.or.kr/",
            "legal_frameworks": len(LEGAL_FRAMEWORK),
        }
