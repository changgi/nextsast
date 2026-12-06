"""
kisa_collector.py — KISA 보호나라 + KNVD 포털 통합 수집기
=============================================================
수집 대상 (보호나라 공식 RSS 5종 + KNVD 상세 크롤러):

  보호나라 RSS (www.boho.or.kr):
  ① 보안공지    B0000133  — 제품별 업데이트 권고, 악성코드 주의
  ② 취약점 정보 B0000302  — KrCERT 직접 발굴 CVE (국내 제품 특화)
  ③ 경보단계    B0000342  — 관심/주의/경계/심각 경보 상태
  ④ 공지사항    B0000132  — KISA 공지
  ⑤ 보고서/가이드B0000127 — 침해사고 보고서

  KNVD 포털 (knvd.krcert.or.kr):
  ⑥ 취약점 공지 상세     — /info/vuln/notice 게시판
  ⑦ CVE 상세 (elkDetail) — CVSS, CWE, 영향제품, 해결버전 구조화

주요 특징:
  - 국내 제품 특화 CVE (한컴오피스, 알집, ipTIME, 그룹웨어 등)
  - 취약점 타이틀에서 CVE ID, 제조사, 제품명, 취약점 유형 자동 추출
  - NVD/KEV/EPSS와 CVE ID 기반 크로스 레퍼런스 자동 연결
  - 경보단계 변화 감지 → SAST 긴급 알림 트리거
  - ISMS-P 2.11.2 준수 — 24시간 모니터링 이력 자동 저장
"""
from __future__ import annotations
import re, requests, logging, json, time, html
from datetime import datetime, timezone
from typing import Dict, List, Optional
from xml.etree import ElementTree as ET
from cve_pipeline.cve_db import CVEDatabase

logger = logging.getLogger("nextsast.kisa")

# ──────────────────────────────────────────────────────────────
# 보호나라 RSS 엔드포인트
# ──────────────────────────────────────────────────────────────
BOHO_RSS = {
    "security_notice": "https://www.boho.or.kr/kr/rss.do?bbsId=B0000133",  # 보안공지
    "vuln_info":       "https://www.boho.or.kr/kr/rss.do?bbsId=B0000302",  # 취약점 정보
    "alert_level":     "https://www.boho.or.kr/kr/rss.do?bbsId=B0000342",  # 경보단계
    "notice":          "https://www.boho.or.kr/kr/rss.do?bbsId=B0000132",  # 공지사항
    "report":          "https://www.boho.or.kr/kr/rss.do?bbsId=B0000127",  # 보고서/가이드
}

BOHO_BASE = "https://www.boho.or.kr"
KNVD_BASE = "https://knvd.krcert.or.kr"

# 취약점 심각도 매핑 (한국어 → 표준)
KO_SEVERITY = {
    "긴급": "CRITICAL", "치명적": "CRITICAL",
    "높음": "HIGH",    "high": "HIGH",
    "보통": "MEDIUM",  "중간": "MEDIUM", "medium": "MEDIUM",
    "낮음": "LOW",     "low": "LOW",
    "정보": "INFO",
}

# 취약점 유형 정규화 (한국어 → CWE 매핑)
VULN_TYPE_MAP = {
    "sql injection": "CWE-89",
    "sql 인젝션": "CWE-89",
    "버퍼오버플로우": "CWE-119",
    "buffer overflow": "CWE-119",
    "임의 코드 실행": "CWE-94",
    "원격 코드 실행": "CWE-94",
    "rce": "CWE-94",
    "xss": "CWE-79",
    "크로스사이트": "CWE-79",
    "xxe": "CWE-611",
    "ssrf": "CWE-918",
    "디렉터리 트래버설": "CWE-22",
    "파일 업로드": "CWE-434",
    "파일 다운로드": "CWE-73",
    "인증 우회": "CWE-287",
    "권한 상승": "CWE-269",
    "정보 노출": "CWE-200",
    "평문 노출": "CWE-312",
    "부적절한 인증": "CWE-287",
    "부적절한 권한": "CWE-269",
    "무결성 검증 미흡": "CWE-354",
    "type confusion": "CWE-843",
    "use after free": "CWE-416",
    "heap overflow": "CWE-122",
    "null pointer": "CWE-476",
    "메모리 참조": "CWE-125",
    "open redirect": "CWE-601",
    "csrf": "CWE-352",
    "xxss": "CWE-79",
    "mark of the web": "CWE-693",
    "보안 기능 우회": "CWE-693",
}

# 경보단계 매핑
ALERT_LEVELS = {
    "정상": 0, "관심": 1, "주의": 2, "경계": 3, "심각": 4,
    "normal": 0, "attention": 1, "caution": 2, "warning": 3, "critical": 4,
}

CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)


class KISACollector:
    """
    KISA 보호나라 + KNVD 통합 수집기
    """

    def __init__(self, db: CVEDatabase):
        self.db = db
        self.session = requests.Session()
        self.session.headers.update({
            "User-Agent": "NextSAST/5.0 KISACollector (security research)",
            "Accept-Language": "ko-KR,ko;q=0.9",
        })
        self._ensure_tables()

    # ─── DB 스키마 확장 ──────────────────────────────────
    def _ensure_tables(self):
        """KISA 전용 테이블 생성"""
        self.db._conn.executescript("""
        -- KISA 보안공지 (보호나라 RSS B0000133)
        CREATE TABLE IF NOT EXISTS kisa_notice (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            title       TEXT NOT NULL,
            link        TEXT UNIQUE NOT NULL,
            pub_date    TEXT,
            feed_type   TEXT,          -- security_notice / vuln_info / report / notice
            cve_ids     TEXT,          -- JSON array, 취약점 정보에서 추출
            vendor      TEXT,          -- 제조사/제품 (MS, Cisco, 한컴 등)
            products    TEXT,          -- JSON array
            vuln_type   TEXT,          -- Type Confusion, SQL Injection 등
            severity    TEXT,          -- CRITICAL/HIGH/MEDIUM/LOW
            cvss_score  REAL,
            cwe_id      TEXT,
            affected_ver TEXT,         -- JSON: [{product, affected, fixed}]
            description TEXT,
            patch_url   TEXT,
            fetched_at  TEXT,
            is_domestic INTEGER DEFAULT 0,  -- 1=국내 제품 취약점
            raw_content TEXT            -- 상세 페이지 HTML 파싱 내용
        );

        -- 경보단계 이력
        CREATE TABLE IF NOT EXISTS kisa_alert (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            level       TEXT NOT NULL,   -- 정상/관심/주의/경계/심각
            level_int   INTEGER,         -- 0~4
            direction   TEXT,            -- UP/DOWN/SAME
            title       TEXT,
            link        TEXT UNIQUE,
            pub_date    TEXT,
            current     INTEGER DEFAULT 0,  -- 현재 경보 (1=최신)
            fetched_at  TEXT
        );

        -- KNVD 취약점 상세 (knvd.krcert.or.kr)
        CREATE TABLE IF NOT EXISTS knvd_vuln (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            cve_id      TEXT UNIQUE,
            knvd_idx    TEXT,           -- KNVD 내부 IDX
            title_ko    TEXT,           -- 한국어 제목
            vendor      TEXT,
            product     TEXT,
            vuln_type   TEXT,
            severity    TEXT,
            cvss_score  REAL,
            cwe_id      TEXT,
            description_ko TEXT,
            affected_products TEXT,     -- JSON [{product, affected, fixed}]
            patch_url   TEXT,
            pub_date    TEXT,
            knvd_url    TEXT,
            is_domestic INTEGER DEFAULT 1,
            created_at  TEXT
        );

        -- CVE ↔ KISA 크로스 레퍼런스
        CREATE TABLE IF NOT EXISTS cve_kisa_xref (
            cve_id      TEXT,
            source_type TEXT,   -- boho_notice / boho_vuln / knvd
            source_id   TEXT,   -- notice id or knvd idx
            linked_at   TEXT,
            PRIMARY KEY (cve_id, source_type, source_id)
        );

        CREATE INDEX IF NOT EXISTS idx_kisa_notice_pub  ON kisa_notice(pub_date DESC);
        CREATE INDEX IF NOT EXISTS idx_kisa_notice_cve  ON kisa_notice(cve_ids);
        CREATE INDEX IF NOT EXISTS idx_kisa_alert_level ON kisa_alert(level_int DESC);
        CREATE INDEX IF NOT EXISTS idx_knvd_cve         ON knvd_vuln(cve_id);
        """)
        self.db.commit()

    # ─── 전체 동기화 ─────────────────────────────────────
    def sync_all(self) -> Dict:
        """보호나라 RSS 5종 + 경보단계 통합 동기화"""
        logger.info("KISA 전체 동기화 시작...")
        result = {}

        for feed_type, url in BOHO_RSS.items():
            items = self._fetch_rss(url)
            saved = self._process_feed(items, feed_type)
            result[feed_type] = {"fetched": len(items), "saved": saved}
            logger.info(f"  [{feed_type}] {len(items)}건 수집, {saved}건 저장")
            time.sleep(1.0)

        # 경보단계 별도 처리
        alert = self._process_alert_level(result.get("alert_level", {}).get("fetched", 0))
        result["current_alert"] = alert

        # CVE 크로스 레퍼런스 생성
        xref_count = self._build_cve_xref()
        result["cve_xref"] = xref_count

        self.db.commit()
        logger.info(f"KISA 동기화 완료: {result}")
        return result

    def sync_rss_only(self) -> Dict:
        """경량 동기화 — 보안공지 + 취약점 정보만"""
        result = {}
        for feed_type in ["security_notice", "vuln_info", "alert_level"]:
            items = self._fetch_rss(BOHO_RSS[feed_type])
            saved = self._process_feed(items, feed_type)
            result[feed_type] = {"fetched": len(items), "saved": saved}
            time.sleep(0.5)
        self._build_cve_xref()
        self.db.commit()
        return result

    # ─── RSS 수집 ─────────────────────────────────────────
    def _fetch_rss(self, url: str) -> List[Dict]:
        """RSS XML 파싱"""
        try:
            resp = self.session.get(url, timeout=15)
            resp.raise_for_status()
            # 인코딩 강제 설정 (보호나라 UTF-8)
            resp.encoding = "utf-8"
            root = ET.fromstring(resp.text)
            items = []
            for item in root.findall(".//item"):
                title = _text(item, "title")
                link  = _text(item, "link").strip()
                pub   = _text(item, "pubDate")
                if title and link:
                    items.append({"title": title, "link": link, "pub_date": pub})
            return items
        except Exception as e:
            logger.warning(f"RSS 수집 실패({url}): {e}")
            return []

    # ─── 피드 처리 ────────────────────────────────────────
    def _process_feed(self, items: List[Dict], feed_type: str) -> int:
        """RSS 아이템 → DB 저장 + 구조화"""
        saved = 0
        for item in items:
            title = item["title"]
            link  = item["link"]
            pub   = item["pub_date"]

            # 중복 확인
            exists = self.db._conn.execute(
                "SELECT id FROM kisa_notice WHERE link=?", (link,)
            ).fetchone()
            if exists:
                continue

            # 메타데이터 추출
            meta = self._extract_meta(title, feed_type)

            now = datetime.now(timezone.utc).isoformat()
            self.db._conn.execute("""
                INSERT OR IGNORE INTO kisa_notice
                (title, link, pub_date, feed_type, cve_ids, vendor, products,
                 vuln_type, severity, cvss_score, cwe_id, description,
                 is_domestic, fetched_at)
                VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)
            """, (
                title, link, pub, feed_type,
                json.dumps(meta["cve_ids"]),
                meta["vendor"],
                json.dumps(meta["products"]),
                meta["vuln_type"],
                meta["severity"],
                meta["cvss_score"],
                meta["cwe_id"],
                meta["description"],
                int(meta["is_domestic"]),
                now,
            ))
            saved += 1
        return saved

    # ─── 메타데이터 추출 ──────────────────────────────────
    def _extract_meta(self, title: str, feed_type: str) -> Dict:
        """
        제목 파싱으로 구조화된 메타데이터 추출

        취약점 정보 제목 패턴:
          "CVE-2025-29867 | 한글과컴퓨터 한컴오피스 Type Confusion 취약점"
          "CVE-2026-24498 | EFM-Networks ipTIME 유무선공유기 제품군 보안 기능 우회"

        보안공지 제목 패턴:
          "MS 3월 보안 위협에 따른 정기 보안 업데이트 권고"
          "Cisco 제품 보안 업데이트 권고"
          "IT 관리자·개발자 대상 유틸리티 도구로 위장한 악성코드 유포 주의 권고"
        """
        meta = {
            "cve_ids": [], "vendor": "", "products": [],
            "vuln_type": "", "severity": "", "cvss_score": None,
            "cwe_id": "", "description": title, "is_domestic": False,
        }

        # CVE ID 추출
        meta["cve_ids"] = CVE_RE.findall(title)

        if feed_type == "vuln_info" and "|" in title:
            # "CVE-XXXX-XXXXX | 제조사 제품 취약점유형" 패턴
            parts = title.split("|", 1)
            right = parts[1].strip() if len(parts) > 1 else title

            # 제조사 추출 (한국어 포함) — 첫 토큰
            tokens = right.split()
            if tokens:
                meta["vendor"] = tokens[0]
                if len(tokens) > 1:
                    meta["products"] = [tokens[1]]

            # 취약점 유형 추출
            title_lower = title.lower()
            for kw, cwe in VULN_TYPE_MAP.items():
                if kw in title_lower or kw in right.lower():
                    meta["vuln_type"] = kw
                    meta["cwe_id"]    = cwe
                    break

            # 국내 제품 판별 (한글 포함)
            if re.search(r"[가-힣]", right):
                meta["is_domestic"] = True

        elif feed_type == "security_notice":
            # 제조사 키워드 추출
            VENDORS = [
                "MS", "Microsoft", "Cisco", "Juniper", "NGINX", "Apache",
                "Android", "Apple", "Adobe", "Oracle", "VMware", "Fortinet",
                "Palo Alto", "F5", "Citrix", "Atlassian", "Ivanti", "Anthropic",
                "Google", "Mozilla", "Samsung", "LG", "한컴", "한글과컴퓨터",
                "이스트소프트", "EFM", "ipTIME", "안랩", "카카오", "네이버",
            ]
            for v in VENDORS:
                if v in title:
                    meta["vendor"] = v
                    break

            # 악성코드 유포 → CRITICAL
            if "악성코드" in title or "랜섬웨어" in title:
                meta["severity"] = "CRITICAL"
            elif "긴급" in title:
                meta["severity"] = "CRITICAL"
            elif "보안 업데이트" in title or "패치" in title:
                meta["severity"] = "HIGH"

        return meta

    # ─── 경보단계 처리 ────────────────────────────────────
    def _process_alert_level(self, fetched_count: int) -> Dict:
        """경보단계 RSS에서 현재 경보 레벨 추출"""
        rows = self.db._conn.execute("""
            SELECT title, pub_date FROM kisa_notice
            WHERE feed_type='alert_level'
            ORDER BY pub_date DESC LIMIT 3
        """).fetchall()

        current_level = "관심"  # 기본값
        current_level_int = 1

        if rows:
            latest = rows[0]["title"]
            # 제목에서 경보 레벨 추출
            # 예: "사이버위기 경보 단계 '주의' → '관심' 하향 조정"
            # 화살표 뒤 레벨이 현재 레벨
            m = re.search(r"→\s*['\']?(\S+?)['\']?\s*(하향|으로|로|\s|$)", latest)
            if m:
                current_level = m.group(1).strip("'\"").strip()
            else:
                # 단순 추출
                for level in ["심각", "경계", "주의", "관심", "정상"]:
                    if level in latest:
                        current_level = level
                        break

            current_level_int = ALERT_LEVELS.get(current_level, 1)

            # 최신 경보 업데이트
            self.db._conn.execute("UPDATE kisa_alert SET current=0")
            self.db._conn.execute("""
                INSERT OR IGNORE INTO kisa_alert
                (level, level_int, title, pub_date, current, fetched_at)
                VALUES (?,?,?,?,1,?)
            """, (
                current_level, current_level_int,
                latest, rows[0]["pub_date"],
                datetime.now(timezone.utc).isoformat()
            ))

        return {
            "current_level":     current_level,
            "current_level_int": current_level_int,
            "is_elevated":       current_level_int >= 2,  # 주의 이상
        }

    # ─── KNVD 취약점 상세 수집 ───────────────────────────
    def fetch_knvd_detail(self, cve_id: str) -> Optional[Dict]:
        """
        KNVD 포털 CVE 상세 페이지 파싱
        URL: https://knvd.krcert.or.kr/elkDetail.do?CVEID={cve_id}
        보호나라 취약점 정보 상세 페이지도 지원
        """
        # 보호나라 상세 (B0000302)에서 먼저 조회
        row = self.db._conn.execute(
            "SELECT link, title FROM kisa_notice WHERE feed_type='vuln_info' AND cve_ids LIKE ?",
            (f'%{cve_id}%',)
        ).fetchone()

        if row:
            detail = self._parse_boho_vuln_detail(row["link"], row["title"])
            if detail:
                self._save_knvd_vuln(cve_id, detail)
                return detail

        return None

    def _parse_boho_vuln_detail(self, url: str, title: str) -> Optional[Dict]:
        """보호나라 취약점 상세 페이지 파싱"""
        try:
            resp = self.session.get(url.strip(), timeout=15)
            resp.encoding = "utf-8"
            text = resp.text

            # CVSS 점수 추출
            cvss_score = None
            m = re.search(r"CVSS\s*점수[^>]*>([0-9.]+)", text)
            if m:
                cvss_score = float(m.group(1))

            # 심각도 추출
            severity = None
            m = re.search(r"심각도[^>]*>\s*<[^>]+>([가-힣A-Za-z]+)", text)
            if m:
                raw_sev = m.group(1).strip()
                severity = KO_SEVERITY.get(raw_sev.lower(), raw_sev.upper())

            # CVE ID 추출
            cve_ids = CVE_RE.findall(title + " " + text[:2000])

            # 영향받는 제품/버전 추출
            affected = self._extract_affected_versions(text)

            # 취약점 유형
            vuln_type = ""
            cwe_id = ""
            for kw, cwe in VULN_TYPE_MAP.items():
                if kw in text.lower():
                    vuln_type = kw
                    cwe_id = cwe
                    break

            # 한국어 설명 추출 (□ 설명 섹션)
            desc_ko = ""
            m = re.search(r"□\s*설명[^o]*?o\s*([^\n□]+)", text, re.DOTALL)
            if m:
                desc_ko = re.sub(r"<[^>]+>", "", m.group(1)).strip()[:500]

            # 패치 URL
            patch_url = ""
            m = re.search(r"참고사이트.*?(https?://[^\s<\"']+)", text, re.DOTALL)
            if m:
                patch_url = m.group(1).strip()

            return {
                "title_ko":    html.unescape(title),
                "cve_ids":     cve_ids,
                "cvss_score":  cvss_score,
                "severity":    severity,
                "vuln_type":   vuln_type,
                "cwe_id":      cwe_id,
                "description_ko": desc_ko,
                "affected":    affected,
                "patch_url":   patch_url,
                "source_url":  url.strip(),
            }
        except Exception as e:
            logger.warning(f"보호나라 상세 파싱 오류({url}): {e}")
            return None

    def _extract_affected_versions(self, text: str) -> List[Dict]:
        """영향받는 제품/버전 테이블 추출"""
        affected = []
        # 버전 패턴: "한컴오피스 2018 | 10.0.0.12681 미만 | 10.0.0.12681"
        pattern = re.compile(
            r"([\w가-힣\s.]+?)\s*\|\s*([\d.]+[^|]+?)\s*\|\s*([\d.]+[^\n|]+)"
        )
        for m in pattern.finditer(text):
            product  = m.group(1).strip()
            affected_ver = m.group(2).strip()
            fixed_ver    = m.group(3).strip()
            if len(product) < 50 and len(affected_ver) < 50:
                affected.append({
                    "product":   product,
                    "affected":  affected_ver,
                    "fixed":     fixed_ver,
                })
        return affected[:20]  # 최대 20개

    def _save_knvd_vuln(self, cve_id: str, detail: Dict):
        """KNVD 취약점 상세 → DB 저장"""
        now = datetime.now(timezone.utc).isoformat()
        self.db._conn.execute("""
            INSERT INTO knvd_vuln (
                cve_id, title_ko, vuln_type, severity, cvss_score,
                cwe_id, description_ko, affected_products, patch_url,
                knvd_url, is_domestic, created_at
            ) VALUES (?,?,?,?,?,?,?,?,?,?,1,?)
            ON CONFLICT(cve_id) DO UPDATE SET
                severity    = excluded.severity,
                cvss_score  = excluded.cvss_score,
                description_ko = excluded.description_ko
        """, (
            cve_id,
            detail.get("title_ko", ""),
            detail.get("vuln_type", ""),
            detail.get("severity", ""),
            detail.get("cvss_score"),
            detail.get("cwe_id", ""),
            detail.get("description_ko", ""),
            json.dumps(detail.get("affected", []), ensure_ascii=False),
            detail.get("patch_url", ""),
            detail.get("source_url", ""),
            now,
        ))
        # CVE 테이블에 KISA 소스 반영
        self.db._conn.execute("""
            INSERT INTO cve (cve_id, data_source, nvd_last_sync)
            VALUES (?, 'KISA', ?)
            ON CONFLICT(cve_id) DO UPDATE SET
                data_source = CASE
                    WHEN data_source LIKE '%KISA%' THEN data_source
                    ELSE data_source||'+KISA' END
        """, (cve_id, now))

    # ─── CVE 크로스 레퍼런스 ──────────────────────────────
    def _build_cve_xref(self) -> int:
        """
        KISA 공지 ↔ CVE 테이블 크로스 레퍼런스 구축
        CVE ID가 있는 공지 → NVD/KEV 데이터와 자동 연결
        """
        rows = self.db._conn.execute("""
            SELECT id, cve_ids FROM kisa_notice
            WHERE cve_ids != '[]' AND cve_ids IS NOT NULL
        """).fetchall()

        linked = 0
        for row in rows:
            try:
                cve_ids = json.loads(row["cve_ids"])
            except Exception:
                continue
            for cve_id in cve_ids:
                cve_id = cve_id.upper()
                # CVE 테이블 KISA 소스 등록
                now = datetime.now(timezone.utc).isoformat()
                self.db._conn.execute("""
                    INSERT INTO cve (cve_id, data_source, nvd_last_sync)
                    VALUES (?, 'KISA', ?)
                    ON CONFLICT(cve_id) DO UPDATE SET
                        data_source = CASE
                            WHEN data_source LIKE '%KISA%' THEN data_source
                            ELSE data_source||'+KISA' END
                """, (cve_id, now))
                # 크로스 레퍼런스 테이블
                self.db._conn.execute("""
                    INSERT OR IGNORE INTO cve_kisa_xref
                    (cve_id, source_type, source_id, linked_at)
                    VALUES (?, 'boho_vuln', ?, ?)
                """, (cve_id, str(row["id"]), now))
                linked += 1

        return linked

    # ─── 조회 API ─────────────────────────────────────────
    def get_current_alert(self) -> Dict:
        """현재 사이버위기 경보단계 조회"""
        row = self.db._conn.execute(
            "SELECT * FROM kisa_alert WHERE current=1 ORDER BY id DESC LIMIT 1"
        ).fetchone()
        if row:
            return dict(row)
        return {"level": "관심", "level_int": 1, "is_elevated": False}

    def get_recent_notices(self, limit: int = 20, feed_type: str = None) -> List[Dict]:
        """최근 보안공지 조회"""
        sql = "SELECT * FROM kisa_notice"
        params = []
        if feed_type:
            sql += " WHERE feed_type=?"
            params.append(feed_type)
        sql += " ORDER BY pub_date DESC LIMIT ?"
        params.append(limit)
        return [dict(r) for r in self.db._conn.execute(sql, params).fetchall()]

    def search_by_vendor(self, vendor: str, limit: int = 10) -> List[Dict]:
        """제조사별 공지 검색"""
        return [dict(r) for r in self.db._conn.execute("""
            SELECT * FROM kisa_notice
            WHERE vendor LIKE ? OR title LIKE ?
            ORDER BY pub_date DESC LIMIT ?
        """, (f"%{vendor}%", f"%{vendor}%", limit)).fetchall()]

    def get_domestic_vulns(self, limit: int = 20) -> List[Dict]:
        """국내 제품 취약점만 조회"""
        return [dict(r) for r in self.db._conn.execute("""
            SELECT n.*, k.description_ko, k.affected_products, k.patch_url
            FROM kisa_notice n
            LEFT JOIN knvd_vuln k ON n.cve_ids LIKE '%'||k.cve_id||'%'
            WHERE n.is_domestic=1
            ORDER BY n.pub_date DESC LIMIT ?
        """, (limit,)).fetchall()]

    def get_kisa_stats(self) -> Dict:
        """KISA 수집 통계"""
        total   = self.db._conn.execute("SELECT COUNT(*) FROM kisa_notice").fetchone()[0]
        notices = self.db._conn.execute(
            "SELECT COUNT(*) FROM kisa_notice WHERE feed_type='security_notice'"
        ).fetchone()[0]
        vulns   = self.db._conn.execute(
            "SELECT COUNT(*) FROM kisa_notice WHERE feed_type='vuln_info'"
        ).fetchone()[0]
        domestic= self.db._conn.execute(
            "SELECT COUNT(*) FROM kisa_notice WHERE is_domestic=1"
        ).fetchone()[0]
        alert   = self.get_current_alert()
        return {
            "total_items":      total,
            "security_notices": notices,
            "vuln_info":        vulns,
            "domestic_vulns":   domestic,
            "current_alert":    alert.get("level", "관심"),
            "alert_elevated":   alert.get("level_int", 1) >= 2,
        }


# ─── 유틸리티 ──────────────────────────────────────────────────
def _text(elem, tag: str) -> str:
    child = elem.find(tag)
    if child is None or child.text is None:
        return ""
    return html.unescape(child.text.strip())
