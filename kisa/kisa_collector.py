"""
kisa_collector.py — KISA 보호나라 + KNVD 통합 수집기
=======================================================
보호나라 RSS 5개 채널 실시간 수집 + 게시글 본문 상세 파싱
  채널①  보안공지     https://www.boho.or.kr/kr/rss.do?bbsId=B0000133
  채널②  취약점 정보  https://www.boho.or.kr/kr/rss.do?bbsId=B0000302
  채널③  공지사항     https://www.boho.or.kr/kr/rss.do?bbsId=B0000132
  채널④  경보단계     https://www.boho.or.kr/kr/rss.do?bbsId=B0000342
  채널⑤  보고서/가이드 https://www.boho.or.kr/kr/rss.do?bbsId=B0000127

수집 데이터:
  - 게시글 메타 (nttId, 제목, 게시일)
  - 본문 파싱: 영향받는 제품, CVE ID 목록, 취약점명(한/영), 해결 방안, 참고 URL
  - 사이버위기 경보단계 (관심/주의/경계/심각)
  - KISA 한국영향도 자동 산정 (한글 키워드 기반)
"""
from __future__ import annotations
import re, logging, time, hashlib
from datetime import datetime, timezone
from typing import Dict, List
import requests
from cve_pipeline.cve_db import CVEDatabase

logger = logging.getLogger("nextsast.kisa")

# ─── 보호나라 RSS 채널 정의 ──────────────────────────────
KISA_RSS_CHANNELS = {
    "SECURITY_NOTICE": {
        "name": "보안공지",
        "url":  "https://www.boho.or.kr/kr/rss.do?bbsId=B0000133",
        "bbs":  "B0000133",
        "menu": "205020",
        "priority": "HIGH",   # 즉시 처리 (보안 업데이트 권고)
    },
    "VULN_INFO": {
        "name": "취약점 정보",
        "url":  "https://www.boho.or.kr/kr/rss.do?bbsId=B0000302",
        "bbs":  "B0000302",
        "menu": "205023",
        "priority": "HIGH",
    },
    "NOTICE": {
        "name": "공지사항",
        "url":  "https://www.boho.or.kr/kr/rss.do?bbsId=B0000132",
        "bbs":  "B0000132",
        "menu": "205022",
        "priority": "MEDIUM",
    },
    "ALERT_LEVEL": {
        "name": "경보단계",
        "url":  "https://www.boho.or.kr/kr/rss.do?bbsId=B0000342",
        "bbs":  "B0000342",
        "menu": "205024",
        "priority": "CRITICAL",  # 경보단계 변경은 즉각 반영
    },
    "REPORT_GUIDE": {
        "name": "보고서/가이드",
        "url":  "https://www.boho.or.kr/kr/rss.do?bbsId=B0000127",
        "bbs":  "B0000127",
        "menu": "205021",
        "priority": "LOW",
    },
}

# 사이버위기 경보단계 4단계
ALERT_LEVELS = {
    "정상": 0, "관심": 1, "주의": 2, "경계": 3, "심각": 4,
}

BOHO_BASE = "https://www.boho.or.kr"

# KISA 한국영향도 가중 키워드
KR_IMPACT_HIGH = [
    "한컴", "한글", "알약", "안랩", "카카오", "네이버",
    "삼성", "LG", "현대", "기아", "국세청", "정부24",
    "안드로이드OS", "국내 제품", "국내 소프트웨어",
    "긴급", "즉시 업데이트", "랜섬웨어", "악성코드 유포",
    "인터넷뱅킹", "공공기관", "금융", "의료기관",
]
KR_IMPACT_MED = [
    "MS", "Microsoft", "Adobe", "Cisco", "Oracle",
    "Apple", "Google", "Mozilla", "VMware", "Juniper",
    "Apache", "Linux", "OpenSSL",
]


class KISACollector:
    """KISA 보호나라 RSS + 상세 본문 수집기"""

    def __init__(self, db: CVEDatabase = None, delay: float = 1.5):
        self.db    = db
        self.delay = delay  # 정중한 크롤링 간격
        self.sess  = requests.Session()
        self.sess.headers.update({
            "User-Agent": "NextSAST/5.0 CVE-Pipeline (+https://github.com/nextsast)",
            "Accept-Language": "ko-KR,ko;q=0.9",
            "Accept-Encoding": "gzip, deflate",
        })

    # ─── 전체 동기화 ───────────────────────────────────────
    def sync_all(self, fetch_detail: bool = True) -> Dict:
        """5개 채널 전체 동기화"""
        logger.info("KISA 보호나라 전체 동기화 시작")
        results = {}

        for ch_key, ch_info in KISA_RSS_CHANNELS.items():
            logger.info(f"  채널: {ch_info['name']} ...")
            try:
                items = self.sync_channel(ch_key, fetch_detail=fetch_detail)
                results[ch_key] = {
                    "name":    ch_info["name"],
                    "fetched": len(items),
                    "new":     sum(1 for i in items if i.get("is_new")),
                }
                logger.info(f"    → {len(items)}건 (신규 {results[ch_key]['new']}건)")
            except Exception as e:
                logger.error(f"  채널 오류 [{ch_info['name']}]: {e}")
                results[ch_key] = {"name": ch_info["name"], "error": str(e)}
            time.sleep(self.delay)

        total_new = sum(r.get("new", 0) for r in results.values())
        logger.info(f"KISA 동기화 완료: 총 신규 {total_new}건")
        return {"channels": results, "total_new": total_new}

    # ─── 채널별 RSS 수집 ──────────────────────────────────
    def sync_channel(self, ch_key: str, fetch_detail: bool = True) -> List[Dict]:
        """단일 RSS 채널 수집"""
        ch = KISA_RSS_CHANNELS[ch_key]
        items = self._fetch_rss(ch["url"])
        result = []

        for item in items:
            ntt_id = _extract_ntt_id(item.get("link", ""))
            if not ntt_id:
                continue

            record = {
                "channel":   ch_key,
                "channel_name": ch["name"],
                "ntt_id":    ntt_id,
                "title":     item.get("title", "").strip(),
                "link":      item.get("link", "").strip(),
                "pub_date":  item.get("pubDate", ""),
                "priority":  ch["priority"],
                "is_new":    False,
            }

            # 상세 본문 파싱 (보안공지, 취약점 정보만 상세 수집)
            if fetch_detail and ch_key in ("SECURITY_NOTICE", "VULN_INFO"):
                detail = self.fetch_detail(record["link"], record["title"])
                record.update(detail)
            elif ch_key == "ALERT_LEVEL":
                record["alert_level"] = _parse_alert_level(record["title"])

            # DB 저장
            if self.db:
                record["is_new"] = self._save_notice(record)

            result.append(record)
            time.sleep(self.delay * 0.5)

        return result

    # ─── 게시글 상세 본문 파싱 ────────────────────────────
    def fetch_detail(self, url: str, title: str = "") -> Dict:
        """
        보안공지/취약점 정보 게시글 본문 파싱
        반환: cve_ids, products, vuln_table, action, refs, kr_impact_score
        """
        detail = {
            "cve_ids":       [],
            "products":      [],
            "vuln_table":    [],   # [{"product","cve_id","vuln_name"}]
            "action":        "",
            "description":   "",
            "refs":          [],
            "kr_impact_score": 0,  # 0~10 한국영향도
            "urgency":       "NORMAL",  # EMERGENCY / URGENT / NORMAL
        }
        try:
            resp = self.sess.get(url.strip(), timeout=20)
            if resp.status_code != 200:
                return detail
            html = resp.text

            # 1) CVE ID 전체 추출
            cves = list(dict.fromkeys(re.findall(r'CVE-\d{4}-\d{4,7}', html)))
            detail["cve_ids"] = cves

            # 2) 테이블에서 제품명|CVE|취약점명 파싱
            rows = re.findall(r'<tr[^>]*>(.*?)</tr>', html, re.DOTALL)
            for row in rows:
                cells = re.findall(r'<td[^>]*>(.*?)</td>', row, re.DOTALL)
                if len(cells) >= 2:
                    texts = [re.sub(r'<[^>]+>', '', c).strip() for c in cells]
                    texts = [re.sub(r'\s+', ' ', t) for t in texts]
                    texts = [t for t in texts if t]
                    if any(re.match(r'CVE-', t) for t in texts):
                        entry = {"product": "", "cve_id": "", "vuln_name": ""}
                        for t in texts:
                            if re.match(r'^CVE-', t):
                                entry["cve_id"] = t
                            elif not entry["product"]:
                                entry["product"] = t
                            else:
                                entry["vuln_name"] = t
                        if entry["cve_id"]:
                            detail["vuln_table"].append(entry)

            # 3) 영향받는 제품 (유니크)
            products = list(dict.fromkeys(
                e["product"] for e in detail["vuln_table"] if e["product"]
            ))
            detail["products"] = products

            # 4) 해결 방안 / 조치 방안
            for kw in ["해결 방안", "조치 방안", "해결방안", "조치방안"]:
                idx = html.find(kw)
                if idx > 0:
                    chunk = html[idx:idx+600]
                    clean = re.sub(r'<[^>]+>', ' ', chunk)
                    clean = re.sub(r'\s+', ' ', clean).strip()
                    detail["action"] = clean[:400]
                    break

            # 5) 참고 URL (외부 링크만)
            ref_idx = html.find("참고 사이트")
            if ref_idx < 0:
                ref_idx = html.find("참고사이트")
            if ref_idx > 0:
                chunk = html[ref_idx:ref_idx+800]
                urls  = re.findall(r'https?://[^\s"<>]+', chunk)
                detail["refs"] = [u.rstrip(".,)") for u in urls if "boho.or.kr" not in u][:10]

            # 6) 설명 (□ 개요 또는 □ 설명 섹션)
            for kw in ["□ 개요", "□ 설명", "개요", "설명"]:
                idx = html.find(kw)
                if idx > 0:
                    chunk = html[idx:idx+500]
                    clean = re.sub(r'<[^>]+>', ' ', chunk)
                    clean = re.sub(r'\s+', ' ', clean).strip()
                    detail["description"] = clean[:300]
                    break

            # 7) 한국영향도 점수 계산
            combined = (title + " " + detail["description"] + " " +
                        " ".join(detail["products"]))
            detail["kr_impact_score"] = _calc_kr_impact(combined)

            # 8) 긴급도 분류
            detail["urgency"] = _classify_urgency(title, detail)

        except Exception as e:
            logger.warning(f"상세 파싱 오류({url}): {e}")
        return detail

    # ─── 경보단계 수집 ────────────────────────────────────
    def get_current_alert_level(self) -> Dict:
        """현재 사이버위기 경보단계 조회"""
        try:
            items = self._fetch_rss(KISA_RSS_CHANNELS["ALERT_LEVEL"]["url"])
            if items:
                latest = items[0]
                level  = _parse_alert_level(latest.get("title", ""))
                return {
                    "level":    level,
                    "level_num": ALERT_LEVELS.get(level, 0),
                    "title":    latest.get("title", ""),
                    "date":     latest.get("pubDate", ""),
                    "link":     latest.get("link", ""),
                }
        except Exception as e:
            logger.error(f"경보단계 조회 오류: {e}")
        return {"level": "정상", "level_num": 0}

    # ─── 내부 메서드 ──────────────────────────────────────
    def _fetch_rss(self, url: str) -> List[Dict]:
        """RSS XML 파싱 (HTML entity 대응)"""
        try:
            resp = self.sess.get(url, timeout=15)
            resp.encoding = "utf-8"
            raw = resp.text

            # CDATA 래핑된 텍스트에서 안전한 XML 추출
            # 방법: regex로 item 필드 직접 파싱 (ET 파싱 실패 대비)
            items = []
            item_blocks = re.findall(r"<item>(.*?)</item>", raw, re.DOTALL)
            for block in item_blocks:
                entry = {}
                for field in ["title", "link", "pubDate"]:
                    m = re.search(
                        rf"<{field}>\s*(?:<!\[CDATA\[)?(.*?)(?:\]\]>)?\s*</{field}>",
                        block, re.DOTALL
                    )
                    if m:
                        val = m.group(1).strip()
                        # HTML entity 디코딩
                        val = re.sub(r"&#(\d+);", lambda x: chr(int(x.group(1))), val)
                        val = re.sub(r"&#x([0-9a-fA-F]+);", lambda x: chr(int(x.group(1),16)), val)
                        val = val.replace("&amp;","&").replace("&lt;","<").replace("&gt;",">").replace("&apos;","'")
                        entry[field] = val.strip()
                if entry:
                    items.append(entry)
            return items
        except Exception as e:
            logger.error(f"RSS 수집 오류({url}): {e}")
            return []

    def _save_notice(self, record: Dict) -> bool:
        """KISA 공지 DB 저장, 신규 여부 반환"""
        if not self.db:
            return False
        ntt_id   = record.get("ntt_id", "")
        channel  = record.get("channel", "")
        rec_hash = hashlib.sha256(
            f"{ntt_id}{channel}{record.get('title','')}".encode()
        ).hexdigest()

        try:
            cur = self.db._conn.execute("""
                INSERT INTO kisa_notice (
                    ntt_id, channel, channel_name, title, link, pub_date,
                    priority, urgency, cve_ids, products, action,
                    description, refs, kr_impact_score, alert_level,
                    vuln_count, rec_hash, fetched_at
                ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                ON CONFLICT(ntt_id, channel) DO UPDATE SET
                    urgency=excluded.urgency,
                    kr_impact_score=excluded.kr_impact_score,
                    rec_hash=excluded.rec_hash,
                    fetched_at=excluded.fetched_at
                WHERE kisa_notice.rec_hash != excluded.rec_hash
            """, (
                ntt_id, channel, record.get("channel_name", ""),
                record.get("title", ""), record.get("link", ""),
                record.get("pub_date", ""), record.get("priority", "NORMAL"),
                record.get("urgency", "NORMAL"),
                ",".join(record.get("cve_ids", [])),
                ",".join(record.get("products", [])[:10]),
                record.get("action", "")[:500],
                record.get("description", "")[:300],
                ",".join(record.get("refs", [])[:5]),
                record.get("kr_impact_score", 0),
                record.get("alert_level", ""),
                len(record.get("vuln_table", [])),
                rec_hash,
                datetime.now(timezone.utc).isoformat(),
            ))
            self.db._conn.commit()
            return cur.rowcount > 0
        except Exception as e:
            logger.warning(f"KISA 공지 저장 오류: {e}")
            return False


# ─── 보조 함수 ─────────────────────────────────────────────
def _extract_ntt_id(url: str) -> str:
    m = re.search(r'nttId=(\d+)', url)
    return m.group(1) if m else ""

def _parse_alert_level(title: str) -> str:
    """경보단계 제목에서 레벨 추출"""
    title = re.sub(r'&#\d+;', "'", title)
    for level in ["심각", "경계", "주의", "관심", "정상"]:
        if level in title:
            return level
    return "정상"

def _calc_kr_impact(text: str) -> int:
    """한국 제품/기관 등장 빈도 기반 한국영향도 0~10 산정"""
    score = 0
    for kw in KR_IMPACT_HIGH:
        if kw in text:
            score += 3
    for kw in KR_IMPACT_MED:
        if kw in text:
            score += 1
    return min(score, 10)

def _classify_urgency(title: str, detail: Dict) -> str:
    """긴급도 분류"""
    # 긴급 키워드
    if any(k in title for k in ["긴급", "즉시", "EMERGENCY", "0-day", "제로데이", "악성코드 유포"]):
        return "EMERGENCY"
    if any(k in title for k in ["보안 업데이트 권고", "취약점 주의", "업데이트 권고"]):
        return "URGENT"
    # CVE 다수 + 제품 중요도
    if len(detail.get("cve_ids", [])) >= 10:
        return "URGENT"
    return "NORMAL"
